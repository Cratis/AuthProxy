// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Represents an implementation of <see cref="IRehearsalConfirmations"/> that calls the confirming service with the
/// signed identity of the caller and the request's tenant.
/// </summary>
/// <remarks>
/// A confirmation is remembered per account, tenant and rehearsal for <see cref="C.Session.TenantRevalidationInterval"/>,
/// the same window a selected tenant is confirmed for. A selection always asks; a revalidation inside the window does not.
/// Answers: <c language="text">401</c>, <c language="text">403</c> and <c language="text">404</c> (the application does not
/// allow switching at all) refuse; any other failure, an unreadable answer or a refused signature is unavailable.
/// A refusal carries the application's reason: the <c language="text">refusal</c> of an answer that does not list the
/// rehearsal or of a <c language="text">401</c> or <c language="text">403</c> body, <c language="text">switching-not-allowed</c>
/// for a <c language="text">404</c>, and <c language="text">forbidden</c> when the application gave none.
/// </remarks>
/// <param name="config">The auth proxy configuration.</param>
/// <param name="httpClientFactory">The HTTP client factory.</param>
/// <param name="signer">The forwarded-identity signer.</param>
/// <param name="memoryCache">The memory cache holding recent confirmations.</param>
/// <param name="logger">The logger.</param>
public sealed class RehearsalConfirmations(
    IOptionsMonitor<C.AuthProxy> config,
    IHttpClientFactory httpClientFactory,
    IForwardedIdentitySigner signer,
    IMemoryCache memoryCache,
    ILogger<RehearsalConfirmations> logger) : IRehearsalConfirmations
{
    const string CachePurpose = "RehearsalConfirmation";

    static readonly JsonSerializerOptions _serializerOptions = new() { PropertyNameCaseInsensitive = true };

    /// <inheritdoc/>
    public async Task<RehearsalConfirmation> Confirm(HttpContext context, string? rehearsal, RehearsalConfirmationPurpose purpose)
    {
        var principal = context.BuildClientPrincipal();
        if (principal is null)
        {
            return RehearsalConfirmation.NoIdentity;
        }

        var current = config.CurrentValue;
        var tenant = context.Items.TryGetValue(TenancyMiddleware.TenantIdItemKey, out var item) && item is string resolved ? resolved : string.Empty;
        var hasAccount = IdentityAccountBinding.TryCreate(principal, current.Authentication.TotalProviderCount, out var account);
        var key = hasAccount ? new CacheKey(CachePurpose, account, tenant, rehearsal?.ToLowerInvariant() ?? string.Empty) : null;
        if (purpose == RehearsalConfirmationPurpose.Revalidate && key is not null && memoryCache.TryGetValue(key, out RehearsalConfirmation? cached) && cached is not null)
        {
            return cached;
        }

        var confirmation = await Ask(context, principal, tenant, rehearsal, purpose, current);
        Remember(key, confirmation, current.Session.TenantRevalidationInterval);
        return confirmation;
    }

    static string Query(string? rehearsal, RehearsalConfirmationPurpose purpose)
    {
        var query = purpose == RehearsalConfirmationPurpose.Select ? "?purpose=select" : "?purpose=revalidate";
        return rehearsal is null ? query : $"{query}&rehearsal={Uri.EscapeDataString(rehearsal)}";
    }

    static RehearsalConfirmation Interpret(SelectableRehearsals answer, string? rehearsal)
    {
        var permission = OverridePermissions.FromWireValue(answer.OverridePermission);
        if (rehearsal is null)
        {
            return new(RehearsalConfirmationStatus.Confirmed, null, permission);
        }

        var declared = (answer.Rehearsals ?? []).FirstOrDefault(_ => string.Equals(_, rehearsal, StringComparison.OrdinalIgnoreCase));
        return RehearsalName.IsValid(declared)
            ? new(RehearsalConfirmationStatus.Confirmed, declared, permission)
            : RehearsalConfirmation.RefusedBecause(RehearsalRefusals.FromWireValue(answer.Refusal));
    }

    static async Task<string> ReadRefusal(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var answer = await response.Content.ReadFromJsonAsync<RefusalAnswer>(_serializerOptions, cancellationToken);
            return RehearsalRefusals.FromWireValue(answer?.Refusal);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            return RehearsalRefusals.Forbidden;
        }
    }

    void Remember(CacheKey? key, RehearsalConfirmation confirmation, TimeSpan interval)
    {
        if (key is null)
        {
            return;
        }

        if (confirmation.Status == RehearsalConfirmationStatus.Confirmed && interval > TimeSpan.Zero)
        {
            memoryCache.Set(key, confirmation, interval);
            return;
        }

        memoryCache.Remove(key);
    }

    async Task<RehearsalConfirmation> Ask(HttpContext context, ClientPrincipal principal, string tenant, string? rehearsal, RehearsalConfirmationPurpose purpose, C.AuthProxy current)
    {
        if (!RehearsalSelectionService.TryResolve(current, out var serviceName, out var service))
        {
            logger.NoConfirmingService();
            return RehearsalConfirmation.Unavailable;
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, service.Backend!.BaseUrl.TrimEnd('/') + WellKnownPaths.RehearsalsSelectable + Query(rehearsal, purpose));
        request.SetMicrosoftIdentityHeaders(principal);
        if (tenant.Length > 0)
        {
            var value = HeaderValue.ToTransportValue(tenant);
            request.Headers.Add(Headers.TenantId, value);
            request.Headers.Add(Headers.LegacyTenantId, value);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        timeout.CancelAfter(service.EffectiveIdentityVerificationTimeout > TimeSpan.Zero ? service.EffectiveIdentityVerificationTimeout : C.Service.DefaultIdentityVerificationTimeout);
        try
        {
            var signing = signer.Sign(request, new(ForwardedIdentityFlow.RehearsalSelection, serviceName));
            if (signing == ForwardedIdentitySigningOutcome.Refused)
            {
                logger.ConfirmationNotSigned(serviceName);
                return RehearsalConfirmation.Unavailable;
            }

            using var client = signing == ForwardedIdentitySigningOutcome.SignatureCreated
                ? httpClientFactory.CreateClient(ForwardedIdentityServiceCollectionExtensions.HttpClientName)
                : httpClientFactory.CreateClient();
            using var response = await client.SendAsync(request, timeout.Token);
            return await Read(response, rehearsal, serviceName, timeout.Token);
        }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException or ForwardedIdentityCouldNotBeSigned)
        {
            logger.ConfirmationUnavailable(serviceName, exception.GetType().Name);
            return RehearsalConfirmation.Unavailable;
        }
    }

    async Task<RehearsalConfirmation> Read(HttpResponseMessage response, string? rehearsal, string serviceName, CancellationToken cancellationToken)
    {
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return RehearsalConfirmation.RefusedBecause(RehearsalRefusals.SwitchingNotAllowed);
        }

        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return RehearsalConfirmation.RefusedBecause(await ReadRefusal(response, cancellationToken));
        }

        if (!response.IsSuccessStatusCode)
        {
            logger.ConfirmationFailed(serviceName, (int)response.StatusCode);
            return RehearsalConfirmation.Unavailable;
        }

        try
        {
            var answer = await response.Content.ReadFromJsonAsync<SelectableRehearsals>(_serializerOptions, cancellationToken);
            return answer is null ? RehearsalConfirmation.Unavailable : Interpret(answer, rehearsal);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            logger.ConfirmationUnreadable(serviceName, exception.GetType().Name);
            return RehearsalConfirmation.Unavailable;
        }
    }

    sealed record CacheKey(string Purpose, IdentityAccountBinding Account, string Tenant, string Rehearsal);

    sealed record SelectableRehearsals(
        [property: JsonPropertyName("rehearsals")] IReadOnlyList<string>? Rehearsals,
        [property: JsonPropertyName("overridePermission")] string? OverridePermission,
        [property: JsonPropertyName("refusal")] string? Refusal = null);

    sealed record RefusalAnswer([property: JsonPropertyName("refusal")] string? Refusal);
}
