// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Serves <see cref="WellKnownPaths.SelectRehearsal"/>, <see cref="WellKnownPaths.AvailabilityOverrides"/> and
/// <see cref="WellKnownPaths.Switching"/>.
/// </summary>
/// <remarks>
/// Both posts change what the signed-in account's requests run with, so they accept only a same-origin JSON request,
/// refuse while the operator lock is closed or an on-behalf session pins the rehearsal, and store nothing the
/// application did not confirm for the caller (<c language="text">purpose=select</c>). A refused selection or override
/// answers <c language="text">403</c> with <c language="text">{ "refusal": "..." }</c>: the application's reason passed
/// through, or one of AuthProxy's own from <see cref="RehearsalRefusals"/>.
/// </remarks>
/// <param name="config">The auth proxy configuration.</param>
/// <param name="cookies">The rehearsal cookies.</param>
/// <param name="confirmations">The application's confirmations.</param>
/// <param name="resolver">The per-request rehearsal resolver.</param>
/// <param name="selectionLock">The operator lock.</param>
public sealed class RehearsalEndpoints(
    IOptionsMonitor<C.AuthProxy> config,
    RehearsalCookies cookies,
    IRehearsalConfirmations confirmations,
    RehearsalResolver resolver,
    IRehearsalSelectionLock selectionLock)
{
    /// <summary>The value reported for something that can be switched.</summary>
    public const string Selectable = "selectable";

    /// <summary>The value reported for something that is decided for the caller.</summary>
    public const string Fixed = "fixed";

    /// <summary>The value reported for something the operator lock keeps closed.</summary>
    public const string DisabledByOperator = "disabled-by-operator";

    const int MaximumBodyLength = 4096;

    /// <summary>
    /// Serves the request when it is for one of the rehearsal endpoints.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <returns><see langword="true"/> when the request was answered; otherwise <see langword="false"/>.</returns>
    public async Task<bool> TryHandle(HttpContext context)
    {
        if (Matches(context, WellKnownPaths.Switching))
        {
            await Switching(context);
            return true;
        }

        if (Matches(context, WellKnownPaths.SelectRehearsal))
        {
            await Change(context, "rehearsal", SelectRehearsal);
            return true;
        }

        if (Matches(context, WellKnownPaths.AvailabilityOverrides))
        {
            await Change(context, "overrides", SetOverrides);
            return true;
        }

        return false;
    }

    static bool Matches(HttpContext context, string path) =>
        context.Request.Path.StartsWithSegments(path, StringComparison.OrdinalIgnoreCase, out var remaining)
        && (!remaining.HasValue || remaining.Value == "/");

    static Task Refuse(HttpContext context, int statusCode, string error)
    {
        context.Response.StatusCode = statusCode;
        return context.Response.WriteAsJsonAsync(new { error });
    }

    /// <summary>
    /// Answers a refusal, which names whom to ask: the operator, the application owner or AuthProxy's operator lock.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="refusal">The refusal, from <see cref="RehearsalRefusals"/> or passed through from the application.</param>
    /// <param name="error">The original error value, retained for clients reading the earlier response form.</param>
    /// <returns>A task for the answer.</returns>
    static Task Refuse(HttpContext context, string refusal, string error)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return context.Response.WriteAsJsonAsync(new { refusal, error });
    }

    static async Task<(bool Valid, string? Value)> ReadValue(HttpContext context, string property)
    {
        if (context.Request.ContentLength is > MaximumBodyLength)
        {
            return (false, null);
        }

        // Read at most one byte past the limit, so a body without a length cannot make us buffer more.
        var buffer = new byte[MaximumBodyLength + 1];
        var length = 0;
        int read;
        while (length < buffer.Length && (read = await context.Request.Body.ReadAsync(buffer.AsMemory(length), context.RequestAborted)) > 0)
        {
            length += read;
        }

        if (length > MaximumBodyLength)
        {
            return (false, null);
        }

        try
        {
            using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty(property, out var value))
            {
                return (false, null);
            }

            return value.ValueKind switch
            {
                JsonValueKind.Null => (true, null),
                JsonValueKind.String => (true, value.GetString()),
                _ => (false, null),
            };
        }
        catch (JsonException)
        {
            return (false, null);
        }
    }

    static Task Confirmed(HttpContext context, object body)
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        return context.Response.WriteAsJsonAsync(body);
    }

    static Task Unconfirmed(HttpContext context, RehearsalConfirmation confirmation) => confirmation.Status switch
    {
        RehearsalConfirmationStatus.Unavailable => Refuse(context, StatusCodes.Status503ServiceUnavailable, "unavailable"),
        RehearsalConfirmationStatus.NoIdentity => Refuse(context, StatusCodes.Status401Unauthorized, "unauthenticated"),
        _ => Refuse(context, confirmation.Refusal ?? RehearsalRefusals.Forbidden, "not-allowed"),
    };

    async Task Switching(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return;
        }

        var current = config.CurrentValue;
        var onBehalf = context.TryGetOnBehalf(out _);
        var selection = TenantSelectionMiddleware.TryGetSelectionOptions(current, out _);
        var forwarded = await resolver.Resolve(context);
        await context.Response.WriteAsJsonAsync(new
        {
            proxy = true,
            tenant = selection && !onBehalf ? Selectable : Fixed,
            rehearsal = selectionLock.IsOpen ? Selectable : DisabledByOperator,
            user = Fixed,
            currentRehearsal = forwarded.Rehearsal,
        });
    }

    async Task Change(HttpContext context, string property, Func<HttpContext, string?, Task> change)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!HttpMethods.IsPost(context.Request.Method))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return;
        }

        var rejection = Rejection(context);
        if (rejection is not null)
        {
            await rejection(context);
            return;
        }

        var (valid, value) = await ReadValue(context, property);
        if (!valid)
        {
            await Refuse(context, StatusCodes.Status400BadRequest, "invalid-request");
            return;
        }

        await change(context, value);
    }

    Func<HttpContext, Task>? Rejection(HttpContext context)
    {
        if (CrossOriginRequests.IsCrossOrigin(context.Request))
        {
            return _ => Refuse(_, StatusCodes.Status403Forbidden, "same-origin-required");
        }

        if (!context.Request.HasJsonContentType())
        {
            return _ => Refuse(_, StatusCodes.Status415UnsupportedMediaType, "json-required");
        }

        if (context.User.Identity?.IsAuthenticated != true)
        {
            return _ => Refuse(_, StatusCodes.Status401Unauthorized, "unauthenticated");
        }

        if (!selectionLock.IsOpen)
        {
            return _ => Refuse(_, RehearsalRefusals.OperatorLockClosed, DisabledByOperator);
        }

        if (RehearsalResolver.TryGetMachineClient(context, out _))
        {
            return _ => Refuse(_, StatusCodes.Status403Forbidden, "credential-bound");
        }

        return context.TryGetOnBehalf(out _) ? _ => Refuse(_, StatusCodes.Status409Conflict, "on-behalf-session-active") : null;
    }

    async Task SelectRehearsal(HttpContext context, string? rehearsal)
    {
        if (rehearsal is null)
        {
            RehearsalCookies.DeleteRehearsal(context);
            await Confirmed(context, new { rehearsal = (string?)null });
            return;
        }

        if (!RehearsalName.IsValid(rehearsal))
        {
            await Refuse(context, StatusCodes.Status400BadRequest, "invalid-request");
            return;
        }

        var confirmation = await confirmations.Confirm(context, rehearsal, RehearsalConfirmationPurpose.Select);
        if (confirmation.Status != RehearsalConfirmationStatus.Confirmed || !cookies.WriteRehearsal(context, confirmation.Rehearsal!))
        {
            await Unconfirmed(context, confirmation.Status == RehearsalConfirmationStatus.Confirmed ? RehearsalConfirmation.NoIdentity : confirmation);
            return;
        }

        await Confirmed(context, new { rehearsal = confirmation.Rehearsal, overridePermission = confirmation.Permission.ToWireValue() });
    }

    async Task SetOverrides(HttpContext context, string? overrides)
    {
        if (overrides is null)
        {
            RehearsalCookies.DeleteOverrides(context);
            await Confirmed(context, new { overrides = (string?)null });
            return;
        }

        if (!AvailabilityOverridesValue.IsWellFormed(overrides))
        {
            await Refuse(context, StatusCodes.Status400BadRequest, "invalid-request");
            return;
        }

        var confirmation = await confirmations.Confirm(context, resolver.ReadRehearsal(context), RehearsalConfirmationPurpose.Select);
        if (confirmation.Status == RehearsalConfirmationStatus.Confirmed && confirmation.Permission == OverridePermission.None)
        {
            await Refuse(context, RehearsalRefusals.OverridesNotAllowed, "not-allowed");
            return;
        }

        if (confirmation.Status != RehearsalConfirmationStatus.Confirmed || !cookies.WriteOverrides(context, overrides))
        {
            await Unconfirmed(context, confirmation.Status == RehearsalConfirmationStatus.Confirmed ? RehearsalConfirmation.NoIdentity : confirmation);
            return;
        }

        await Confirmed(context, new { overrides, overridePermission = confirmation.Permission.ToWireValue() });
    }
}
