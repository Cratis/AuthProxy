// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Resolves the rehearsal and availability overrides a request runs with.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><description>A machine client runs in the rehearsal its client registration names, otherwise production.</description></item>
/// <item><description>An on-behalf session runs in the rehearsal it was pinned to, whatever the browser holds.</description></item>
/// <item><description>While the operator lock is closed, nothing is forwarded and stale selections are removed.</description></item>
/// <item><description>A selection is confirmed again at the tenant revalidation interval. On any failure the request falls back
/// to production; a refusal also removes the selection, while an application that did not answer leaves it in place for the
/// next request.</description></item>
/// <item><description>Overrides are forwarded only with a permission the application confirmed.</description></item>
/// </list>
/// </remarks>
/// <param name="config">The auth proxy configuration.</param>
/// <param name="cookies">The rehearsal cookies.</param>
/// <param name="confirmations">The application's confirmations.</param>
/// <param name="selectionLock">The operator lock.</param>
/// <param name="logger">The logger.</param>
public sealed class RehearsalResolver(
    IOptionsMonitor<C.AuthProxy> config,
    RehearsalCookies cookies,
    IRehearsalConfirmations confirmations,
    IRehearsalSelectionLock selectionLock,
    ILogger<RehearsalResolver> logger)
{
    /// <summary>
    /// Resolves the request's rehearsal.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <returns>What is forwarded.</returns>
    public async Task<ForwardedRehearsal> Resolve(HttpContext context)
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return ForwardedRehearsal.Production;
        }

        var enabled = selectionLock.IsOpen;
        if (TryGetMachineClient(context, out var clientId))
        {
            // A machine client never selects: its registration decides, and cookies are not its to carry.
            return Pinned(CredentialRehearsals.ForClient(clientId, config.CurrentValue.Rehearsals, enabled));
        }

        if (context.TryGetOnBehalf(out var onBehalf))
        {
            return Pinned(enabled ? onBehalf.Session.Rehearsal : null);
        }

        if (!enabled)
        {
            ForgetSelections(context);
            return ForwardedRehearsal.Production;
        }

        var rehearsal = ReadRehearsal(context);
        var overrides = ReadOverrides(context);
        if (rehearsal is null && overrides is null)
        {
            return ForwardedRehearsal.Production;
        }

        var confirmation = await confirmations.Confirm(context, rehearsal, RehearsalConfirmationPurpose.Revalidate);
        switch (confirmation.Status)
        {
            case RehearsalConfirmationStatus.Confirmed:
                return new(confirmation.Rehearsal, overrides, confirmation.Permission);

            case RehearsalConfirmationStatus.Refused:
                Forget(context, rehearsal);
                return ForwardedRehearsal.Production;

            default:
                logger.RehearsalNotConfirmed();
                return ForwardedRehearsal.Production;
        }
    }

    /// <summary>
    /// Reads the rehearsal the signed-in account selected, removing a cookie that is not valid for it.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <returns>The selected rehearsal, or <see langword="null"/>.</returns>
    public string? ReadRehearsal(HttpContext context)
    {
        var rehearsal = cookies.ReadRehearsal(context, out var invalid);
        if (invalid)
        {
            logger.RehearsalCookieRejected();
            RehearsalCookies.DeleteRehearsal(context);
        }

        return rehearsal;
    }

    /// <summary>
    /// Checks whether the caller is a machine client authenticated with a client-credentials token AuthProxy issued.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="clientId">The client the token was issued to.</param>
    /// <returns><see langword="true"/> for a machine client; otherwise <see langword="false"/>.</returns>
    internal static bool TryGetMachineClient(HttpContext context, out string? clientId)
    {
        var identity = context.User.Identities.FirstOrDefault(_ => _.IsAuthenticated && _.AuthenticationType == ClientCredentialsDefaults.AuthenticationScheme);
        clientId = identity?.FindFirst("client_id")?.Value;
        return identity is not null;
    }

    static ForwardedRehearsal Pinned(string? rehearsal) =>
        RehearsalName.IsValid(rehearsal) ? new(rehearsal, null, OverridePermission.None) : ForwardedRehearsal.Production;

    static void ForgetSelections(HttpContext context)
    {
        if (context.Request.Cookies.ContainsKey(Cookies.Rehearsal))
        {
            RehearsalCookies.DeleteRehearsal(context);
        }

        if (context.Request.Cookies.ContainsKey(Cookies.AvailabilityOverrides))
        {
            RehearsalCookies.DeleteOverrides(context);
        }
    }

    string? ReadOverrides(HttpContext context)
    {
        var overrides = cookies.ReadOverrides(context, out var invalid);
        if (invalid)
        {
            logger.OverridesCookieRejected();
            RehearsalCookies.DeleteOverrides(context);
        }

        return overrides;
    }

    void Forget(HttpContext context, string? rehearsal)
    {
        if (rehearsal is null)
        {
            RehearsalCookies.DeleteOverrides(context);
            return;
        }

        logger.RehearsalRefused();
        RehearsalCookies.DeleteRehearsal(context);
    }
}
