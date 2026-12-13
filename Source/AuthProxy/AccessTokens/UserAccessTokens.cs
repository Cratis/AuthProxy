// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.BackendHops;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.AccessTokens;

/// <summary>
/// Represents an implementation of <see cref="IUserAccessTokens"/> that redeems the session's refresh token at the
/// identity provider's token endpoint (RFC 6749 section 6) for each audience, and caches the result until shortly
/// before it expires.
/// </summary>
/// <remarks>
/// AuthProxy authenticates the refresh the way it authenticates the sign-in: with the provider's client secret, or
/// with the client assertion of its certificate or federated credential. A provider that rotates refresh tokens gets
/// the new one stored. Refreshes for one session are serialized within this instance, so concurrent requests do
/// not race to redeem the same refresh token. Proxied requests cache tokens per backend destination binding as
/// well as audience, so a backend-only configuration reload cannot reuse a token acquired for the old destination.
/// </remarks>
/// <param name="store">The <see cref="IUserTokenStore"/> holding refresh and access tokens.</param>
/// <param name="oidcOptions">The OIDC handler options, for each provider's client and metadata.</param>
/// <param name="authentication">The authentication configuration, for each provider's client credential.</param>
/// <param name="config">The gateway configuration.</param>
/// <param name="clientAssertions">The <see cref="IOidcClientAssertions"/> for providers authenticated by assertion.</param>
/// <param name="httpClientFactory">The <see cref="IHttpClientFactory"/> for the token endpoint.</param>
/// <param name="timeProvider">The <see cref="TimeProvider"/>.</param>
/// <param name="logger">The <see cref="ILogger"/> for diagnostics.</param>
public sealed class UserAccessTokens(
    IUserTokenStore store,
    IOptionsMonitor<OpenIdConnectOptions> oidcOptions,
    IOptionsMonitor<C.Authentication> authentication,
    IOptionsMonitor<C.AuthProxy> config,
    IOidcClientAssertions clientAssertions,
    IHttpClientFactory httpClientFactory,
    TimeProvider timeProvider,
    ILogger<UserAccessTokens> logger) : IUserAccessTokens
{
    /// <summary>
    /// The name of the HTTP client used for the token endpoint.
    /// </summary>
    public const string HttpClientName = "Cratis.AuthProxy.UserAccessTokens";

    /// <summary>
    /// How long before its expiry a cached access token is renewed.
    /// </summary>
    public static readonly TimeSpan RenewalMargin = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The lifetime assumed for an access token whose response states none.
    /// </summary>
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(5);

    static readonly TimeSpan _refreshTimeout = TimeSpan.FromSeconds(10);
    static readonly TimeSpan _refreshRejectionBackoff = TimeSpan.FromSeconds(30);

    readonly SemaphoreSlim[] _refreshLocks = [.. Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1))];

    /// <inheritdoc/>
    public async Task<UserAccessTokenResult> GetFor(string sessionId, C.ServiceAccessToken accessToken, CancellationToken cancellationToken)
    {
        var session = await store.Get(sessionId, cancellationToken);
        if (session is null)
        {
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.NoRefreshToken);
        }

        if (!string.IsNullOrWhiteSpace(accessToken.Provider)
            && !string.Equals(OidcProviderScheme.FromName(accessToken.Provider), session.Scheme, StringComparison.Ordinal))
        {
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.WrongProvider);
        }

        var audience = AudienceKey(session.Scheme, accessToken);
        if (await CachedResult(sessionId, audience, cancellationToken) is { } cached)
        {
            return cached;
        }

        // The caller may stop waiting, but a started redemption must finish and persist any rotation.
        return await RefreshUnderLock(sessionId, audience, accessToken).WaitAsync(cancellationToken);
    }

    static string AudienceKey(string scheme, C.ServiceAccessToken accessToken)
    {
        var scopes = string.Join(' ', accessToken.Scopes.Select(_ => _.Trim()).Where(_ => _.Length > 0).Order(StringComparer.Ordinal));
        var material = $"{scheme}\n{scopes}\n{accessToken.Resource.Trim()}\n{accessToken.DestinationBinding}";
        return WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }

    static string? StringProperty(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    static TimeSpan Lifetime(JsonElement root) =>
        root.TryGetProperty("expires_in", out var value) ? ReadLifetime(value) ?? DefaultLifetime : DefaultLifetime;

    static TimeSpan? ReadLifetime(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Number => value.TryGetInt64(out var seconds) && seconds > 0 ? TimeSpan.FromSeconds(seconds) : null,
        JsonValueKind.String => long.TryParse(value.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds > 0 ? TimeSpan.FromSeconds(seconds) : null,
        _ => null
    };

    static bool TryReadBearerToken(JsonElement root, out string token)
    {
        token = string.Empty;
        var value = root.ValueKind == JsonValueKind.Object ? StringProperty(root, "access_token") : null;
        if (value is not { Length: > 0 }
            || !string.Equals(StringProperty(root, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        token = value;
        return true;
    }

    static DateTimeOffset RenewalTime(DateTimeOffset now, TimeSpan lifetime) =>
        now + lifetime - (lifetime > RenewalMargin * 2 ? RenewalMargin : lifetime / 2);

    static void AddScopeAndResource(Dictionary<string, string> form, C.ServiceAccessToken accessToken)
    {
        var scopes = string.Join(' ', accessToken.Scopes.Select(_ => _.Trim()).Where(_ => _.Length > 0));
        if (scopes.Length > 0)
        {
            form["scope"] = scopes;
        }

        if (!string.IsNullOrWhiteSpace(accessToken.Resource))
        {
            form["resource"] = accessToken.Resource.Trim();
        }
    }

    async Task<UserAccessTokenResult> RefreshUnderLock(string sessionId, string audience, C.ServiceAccessToken accessToken)
    {
        var refreshLock = _refreshLocks[(uint)StringComparer.Ordinal.GetHashCode(sessionId) % (uint)_refreshLocks.Length];
        if (!await refreshLock.WaitAsync(_refreshTimeout))
        {
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
        }

        using var operation = new CancellationTokenSource(_refreshTimeout);
        var cancellationToken = operation.Token;
        try
        {
            // Another request for this session may have refreshed while this one waited.
            if (await CachedResult(sessionId, audience, cancellationToken) is { } refreshed)
            {
                return refreshed;
            }

            var session = await store.Get(sessionId, cancellationToken);
            return session is null
                ? UserAccessTokenResult.Failed(UserAccessTokenFailure.NoRefreshToken)
                : await Refresh(new RefreshRequest(sessionId, session, audience, accessToken), cancellationToken);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested)
        {
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
        }
        finally
        {
            refreshLock.Release();
        }
    }

    async Task<UserAccessTokenResult?> CachedResult(string sessionId, string audience, CancellationToken cancellationToken)
    {
        if (await store.GetAccessToken(sessionId, audience, cancellationToken) is { } cached
            && cached.RenewAt > timeProvider.GetUtcNow())
        {
            return UserAccessTokenResult.Success(cached.Value);
        }

        return await store.IsRefreshRejected(sessionId, audience, cancellationToken)
            ? UserAccessTokenResult.Failed(UserAccessTokenFailure.RefreshTokenRejected)
            : null;
    }

    async Task<UserAccessTokenResult> Refresh(RefreshRequest refresh, CancellationToken cancellationToken)
    {
        var session = refresh.Session;
        var provider = authentication.CurrentValue.OidcProviders
            .FirstOrDefault(_ => string.Equals(OidcProviderScheme.FromName(_.Name), session.Scheme, StringComparison.Ordinal));
        if (provider is null)
        {
            var oauthProvider = authentication.CurrentValue.OAuthProviders
                .FirstOrDefault(_ => _.KeepTokens && string.Equals(OidcProviderScheme.FromName(_.Name), session.Scheme, StringComparison.Ordinal));
            if (oauthProvider is not null)
            {
                return await RefreshOAuth(refresh, oauthProvider, cancellationToken);
            }

            logger.ProviderNoLongerConfigured(session.Scheme);
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
        }

        try
        {
            var options = oidcOptions.Get(session.Scheme);
            var tokenEndpoint = await OidcClientAuthentication.TokenEndpointOf(options, cancellationToken);
            if (!BackendHopHosts.AllowsIdentityBackChannel(config.CurrentValue, tokenEndpoint))
            {
                logger.TokenEndpointRequiresHttps(session.Scheme);
                return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
            {
                Content = new FormUrlEncodedContent(await Form(refresh, new RefreshClient(provider, options, tokenEndpoint), cancellationToken))
            };
            request.Headers.Accept.ParseAdd("application/json");

            using var response = await httpClientFactory.CreateClient(HttpClientName).SendAsync(request, cancellationToken);
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            return await ReadRefreshResponse(refresh, response, document.RootElement);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or JsonException or OidcClientCredentialUnavailable or InvalidOperationException or IOException
            || exception is OperationCanceledException)
        {
            logger.RefreshFailed(session.Scheme, exception);
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
        }
    }

    async Task<UserAccessTokenResult> RefreshOAuth(RefreshRequest refresh, C.OAuthProvider provider, CancellationToken cancellationToken)
    {
        var session = refresh.Session;
        try
        {
            if (!BackendHopHosts.AllowsIdentityBackChannel(config.CurrentValue, provider.TokenEndpoint))
            {
                logger.TokenEndpointRequiresHttps(session.Scheme);
                return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
            }

            var form = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = session.RefreshToken,
                ["client_id"] = provider.ClientId,
                ["client_secret"] = provider.ClientSecret,
            };
            using var request = new HttpRequestMessage(HttpMethod.Post, provider.TokenEndpoint)
            {
                Content = new FormUrlEncodedContent(form)
            };
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.UserAgent.ParseAdd("Cratis-AuthProxy/1.0");

            using var response = await httpClientFactory.CreateClient(HttpClientName).SendAsync(request, cancellationToken);
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            return await ReadRefreshResponse(refresh, response, document.RootElement);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or JsonException or InvalidOperationException or IOException
            || exception is OperationCanceledException)
        {
            logger.RefreshFailed(session.Scheme, exception);
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
        }
    }

    async Task<UserAccessTokenResult> ReadRefreshResponse(RefreshRequest refresh, HttpResponseMessage response, JsonElement root)
    {
        // GitHub answers a refused refresh with HTTP 200 and an error field, so the status alone is not the verdict.
        if (!response.IsSuccessStatusCode || (root.ValueKind == JsonValueKind.Object && StringProperty(root, "error") is { Length: > 0 }))
        {
            return await HandleRefreshRefusal(refresh, response, root);
        }

        if (!TryReadBearerToken(root, out var token))
        {
            logger.RefreshAnsweredWithoutBearerToken(refresh.Session.Scheme);
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
        }

        // The old refresh token may already be invalid. Save the replacement before starting the cache deadline.
        await StoreRotatedRefreshToken(refresh, root);
        using var persistence = new CancellationTokenSource(_refreshTimeout, timeProvider);
        await CacheAccessToken(refresh, root, token, persistence.Token);

        // A logout during redemption must also prevent this request from forwarding the new token.
        return await store.Get(refresh.SessionId, persistence.Token) is null
            ? UserAccessTokenResult.Failed(UserAccessTokenFailure.NoRefreshToken)
            : UserAccessTokenResult.Success(token);
    }

    async Task StoreRotatedRefreshToken(RefreshRequest refresh, JsonElement root)
    {
        var session = refresh.Session;
        if (StringProperty(root, "refresh_token") is { Length: > 0 } rotated && rotated != session.RefreshToken)
        {
            await store.Update(refresh.SessionId, session with { RefreshToken = rotated }, CancellationToken.None);
        }
    }

    async Task CacheAccessToken(RefreshRequest refresh, JsonElement root, string token, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var lifetime = Lifetime(root);
        var renewAt = RenewalTime(now, lifetime);
        await store.SetAccessToken(new UserTokenAudience(refresh.SessionId, refresh.Audience), new CachedUserAccessToken(token, now + lifetime, renewAt), renewAt, cancellationToken);
    }

    async Task<UserAccessTokenResult> HandleRefreshRefusal(RefreshRequest refresh, HttpResponseMessage response, JsonElement root)
    {
        var error = root.ValueKind == JsonValueKind.Object ? StringProperty(root, "error") : null;
        logger.RefreshRefused(refresh.Session.Scheme, (int)response.StatusCode, error ?? "(none)");
        if (string.Equals(error, "invalid_grant", StringComparison.Ordinal) || string.Equals(error, "bad_refresh_token", StringComparison.Ordinal))
        {
            // invalid_grant may mean missing consent or resource-specific policy, not a dead session.
            using var persistence = new CancellationTokenSource(_refreshTimeout, timeProvider);
            await store.SetRefreshRejected(refresh.SessionId, refresh.Audience, timeProvider.GetUtcNow() + _refreshRejectionBackoff, persistence.Token);
            return UserAccessTokenResult.Failed(UserAccessTokenFailure.RefreshTokenRejected);
        }

        return UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable);
    }

    async Task<Dictionary<string, string>> Form(RefreshRequest refresh, RefreshClient client, CancellationToken cancellationToken)
    {
        var session = refresh.Session;
        var accessToken = refresh.AccessToken;
        var provider = client.Provider;
        var options = client.Options;
        var form = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = session.RefreshToken,
            ["client_id"] = options.ClientId!,
        };

        AddScopeAndResource(form, accessToken);

        if (provider.UsesClientAssertion)
        {
            form["client_assertion_type"] = OidcClientAuthentication.JwtBearerAssertionType;
            form["client_assertion"] = await clientAssertions.Create(session.Scheme, provider, client.TokenEndpoint, cancellationToken);
        }
        else if (!string.IsNullOrEmpty(options.ClientSecret))
        {
            form["client_secret"] = options.ClientSecret;
        }

        return form;
    }

    sealed record RefreshRequest(string SessionId, UserTokenSession Session, string Audience, C.ServiceAccessToken AccessToken);

    sealed record RefreshClient(C.OidcProvider Provider, OpenIdConnectOptions Options, string TokenEndpoint);
}
