// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net.Http.Headers;
using System.Security.Claims;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.Invites;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Links;

/// <summary>
/// Posts the freshly authenticated subject of a link challenge to the application's configured
/// <see cref="C.Link.ExchangeUrl"/>. It mirrors the invite-exchange call
/// (<see cref="Invites.InviteMiddleware"/>): the subject and identity provider are read from the second
/// provider's principal and posted with the one-time link token as the bearer credential. Crucially, the
/// new identity is never signed in, so the user's primary session is preserved.
/// </summary>
/// <param name="config">The auth proxy configuration monitor.</param>
/// <param name="httpClientFactory">The HTTP client factory used for the exchange call.</param>
/// <param name="logger">The logger.</param>
/// <param name="canonicalIdentityResolver">The shared canonical identity resolver, or <see langword="null"/> for legacy-compatible direct construction.</param>
public class LinkSubjectExchanger(
    IOptionsMonitor<C.AuthProxy> config,
    IHttpClientFactory httpClientFactory,
    ILogger<LinkSubjectExchanger> logger,
    ICanonicalIdentityResolver? canonicalIdentityResolver) : ILinkSubjectExchanger
{
    /// <summary>
    /// Initializes a legacy-compatible exchanger that sanitizes reserved canonical claims without resolving canonical providers.
    /// </summary>
    /// <param name="config">The auth proxy configuration monitor.</param>
    /// <param name="httpClientFactory">The HTTP client factory used for the exchange call.</param>
    /// <param name="logger">The logger.</param>
    public LinkSubjectExchanger(
        IOptionsMonitor<C.AuthProxy> config,
        IHttpClientFactory httpClientFactory,
        ILogger<LinkSubjectExchanger> logger)
        : this(config, httpClientFactory, logger, null)
    {
    }

    /// <inheritdoc/>
    public async Task<LinkExchangeResult> Exchange(ClaimsPrincipal? principal, AuthenticationProperties properties, string? scheme = null)
    {
        var exchangeUrl = config.CurrentValue.Link?.ExchangeUrl;
        if (string.IsNullOrWhiteSpace(exchangeUrl))
        {
            logger.LinkExchangeUrlNotConfigured();
            return LinkExchangeResult.Failed;
        }

        if (!TryReadLinkToken(properties, out var linkToken))
        {
            logger.LinkTokenMissing();
            return LinkExchangeResult.Failed;
        }

        if (LinkConfirmingAccount.Read(properties) is not { } confirmingAccount)
        {
            logger.LinkConfirmingAccountMissing();
            return LinkExchangeResult.Failed;
        }

        var canonicalResolution = canonicalIdentityResolver?.Resolve(principal, scheme ?? principal?.Identity?.AuthenticationType)
            ?? CanonicalIdentityResolution.SanitizedLegacy(principal);
        if (!HasUsableIdentity(canonicalResolution))
        {
            return LinkExchangeResult.Failed;
        }

        var subject = SubjectOf(canonicalResolution, principal);
        if (string.IsNullOrWhiteSpace(subject))
        {
            logger.LinkSubjectMissing();
            return LinkExchangeResult.Failed;
        }

        using var client = httpClientFactory.CreateClient();
        var linkedLogin = (subject, IdentityProviderOf(canonicalResolution, principal, scheme));
        var payload = BuildPayload(canonicalResolution, linkedLogin, principal, confirmingAccount);
        using var request = BuildRequest(exchangeUrl, linkToken!, payload);
        return await Send(client, request, exchangeUrl);
    }

    static HttpRequestMessage BuildRequest(string exchangeUrl, string linkToken, JsonContent payload) =>
        new(HttpMethod.Post, exchangeUrl)
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", linkToken) },
            Content = payload
        };

    static JsonContent BuildPayload(
        CanonicalIdentityResolution resolution,
        (string Subject, string IdentityProvider) linkedLogin,
        ClaimsPrincipal? principal,
        Dictionary<string, string> confirmingAccount)
    {
        var payload = new Dictionary<string, object?> { ["subject"] = linkedLogin.Subject };
        if (resolution.Identity is { } canonicalIdentity)
        {
            payload["providerKey"] = canonicalIdentity.ProviderKey;
            payload["issuer"] = canonicalIdentity.NormalizedIssuer;
        }

        payload["identityProvider"] = linkedLogin.IdentityProvider;
        if (principal is not null)
        {
            var email = InvitationClaimReader.ResolveAuthenticatedEmail(principal);
            if (!string.IsNullOrWhiteSpace(email.Address))
            {
                payload["email"] = email.Address;
                if (email.Verified is { } verified)
                {
                    payload["emailVerified"] = verified;
                }
            }
        }

        payload["version"] = 2;
        payload["confirmingAccount"] = confirmingAccount;

        return JsonContent.Create(payload, options: JsonSerializerOptions.Web);
    }

    static bool TryReadLinkToken(AuthenticationProperties properties, out string? linkToken) =>
        properties.Items.TryGetValue(LinkMiddleware.LinkTokenPropertyKey, out linkToken)
        && !string.IsNullOrWhiteSpace(linkToken);

    static bool HasUsableIdentity(CanonicalIdentityResolution resolution) =>
        !resolution.IsConfigured || (resolution.Succeeded && resolution.Identity is not null);

    static string SubjectOf(CanonicalIdentityResolution resolution, ClaimsPrincipal? principal) =>
        resolution.Identity?.Subject
        ?? principal?.FindFirst("sub")?.Value
        ?? principal?.FindFirst("oid")?.Value
        ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value
        ?? principal?.FindFirst("id")?.Value
        ?? string.Empty;

    string IdentityProviderOf(CanonicalIdentityResolution resolution, ClaimsPrincipal? principal, string? scheme)
    {
        // The scheme names the provider that was actually challenged — authoritative over anything sniffed
        // from claims, which for some providers bottoms out in the meaningless "AuthenticationTypes.Federation".
        return resolution.Identity?.ProviderKey
            ?? OidcProviderScheme.NameFromScheme(config.CurrentValue.Authentication, scheme)
            ?? principal?.FindFirst("iss")?.Value
            ?? principal?.FindFirst("identity_provider")?.Value
            ?? principal?.FindFirst("http://schemas.microsoft.com/accesscontrolservice/2010/07/claims/identityprovider")?.Value
            ?? principal?.Identity?.AuthenticationType
            ?? string.Empty;
    }

    async Task<LinkExchangeResult> Send(HttpClient client, HttpRequestMessage request, string exchangeUrl)
    {
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request);
        }
        catch (Exception ex)
        {
            logger.FailedToCallLinkExchangeEndpoint(ex, exchangeUrl);
            return LinkExchangeResult.Failed;
        }

        if (!response.IsSuccessStatusCode)
        {
            logger.LinkExchangeEndpointFailed((int)response.StatusCode);
            return LinkExchangeResult.Failed;
        }

        logger.LinkExchangedSuccessfully();
        return LinkExchangeResult.Success;
    }
}
