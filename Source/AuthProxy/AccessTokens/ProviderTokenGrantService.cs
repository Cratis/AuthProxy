// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.AccessTokens;

/// <summary>
/// Represents the back channel on which an allow-listed service obtains the access token a signed-in person holds at an
/// OAuth provider, so it can act as that person from work that has no browser request.
/// </summary>
/// <remarks>
/// A grant needs three things to line up: the caller proves its client secret, the provider is on that client's
/// allow-list and keeps tokens, and the subject has a live session whose refresh token AuthProxy holds. The token is
/// returned to the caller only, is meant to be used straight away, and is never logged. Each grant is logged with the
/// client and provider, never the subject or the token.
/// </remarks>
/// <param name="config">The gateway configuration, which holds the allow-listed clients.</param>
/// <param name="authentication">The authentication configuration, which holds the providers.</param>
/// <param name="store">The <see cref="IUserTokenStore"/> that finds a subject's session.</param>
/// <param name="tokens">The <see cref="IUserAccessTokens"/> that obtains the access token.</param>
/// <param name="logger">The <see cref="ILogger"/> for the audit trail.</param>
public sealed class ProviderTokenGrantService(
    IOptionsMonitor<C.AuthProxy> config,
    IOptionsMonitor<C.Authentication> authentication,
    IUserTokenStore store,
    IUserAccessTokens tokens,
    ILogger<ProviderTokenGrantService> logger)
{
    /// <summary>
    /// Gets whether any client is configured, which is the only case in which the endpoint exists.
    /// </summary>
    /// <param name="configuration">The gateway configuration.</param>
    /// <returns><see langword="true"/> when at least one client is allow-listed.</returns>
    public static bool IsConfigured(C.AuthProxy configuration) => configuration.ProviderTokenGrants?.Clients.Count > 0;

    /// <summary>
    /// Grants a subject's access token to a client.
    /// </summary>
    /// <param name="clientId">The client identifier the caller presented.</param>
    /// <param name="clientSecret">The client secret the caller presented.</param>
    /// <param name="providerName">The name of the OAuth provider.</param>
    /// <param name="subject">The canonical subject of the person at that provider.</param>
    /// <param name="cancellationToken">The <see cref="CancellationToken"/> for the operation.</param>
    /// <returns>The outcome.</returns>
    public async Task<ProviderTokenGrantResult> Grant(string? clientId, string? clientSecret, string? providerName, string? subject, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrEmpty(clientSecret))
        {
            return ProviderTokenGrantResult.Error(StatusCodes.Status400BadRequest, "invalid_request");
        }

        var client = Authenticate(clientId, clientSecret);
        if (client is null)
        {
            logger.ClientRejected(clientId);
            return ProviderTokenGrantResult.Error(StatusCodes.Status401Unauthorized, "invalid_client");
        }

        if (string.IsNullOrWhiteSpace(providerName) || string.IsNullOrWhiteSpace(subject))
        {
            return ProviderTokenGrantResult.Error(StatusCodes.Status400BadRequest, "invalid_request");
        }

        var provider = authentication.CurrentValue.OAuthProviders.FirstOrDefault(_ => _.KeepTokens && string.Equals(_.Name, providerName, StringComparison.OrdinalIgnoreCase));
        if (provider is null || !client.Providers.Any(_ => string.Equals(_, provider.Name, StringComparison.OrdinalIgnoreCase)))
        {
            logger.ProviderNotAllowed(clientId, providerName);
            return ProviderTokenGrantResult.Error(StatusCodes.Status403Forbidden, "access_denied");
        }

        var scheme = OidcProviderScheme.FromName(provider.Name);
        var sessionId = await store.FindBySubject(scheme, subject, cancellationToken);
        if (sessionId is null)
        {
            return ProviderTokenGrantResult.Error(StatusCodes.Status404NotFound, "no_token");
        }

        var result = await tokens.GetFor(sessionId, new C.ServiceAccessToken { Provider = provider.Name }, cancellationToken);
        if (result.Succeeded)
        {
            logger.Granted(clientId, provider.Name);
            return ProviderTokenGrantResult.Success(result.Token!);
        }

        return result.Failure switch
        {
            UserAccessTokenFailure.RefreshTokenRejected => ProviderTokenGrantResult.Error(StatusCodes.Status410Gone, "token_rejected"),
            UserAccessTokenFailure.ProviderUnavailable => ProviderTokenGrantResult.Error(StatusCodes.Status503ServiceUnavailable, "provider_unavailable"),
            _ => ProviderTokenGrantResult.Error(StatusCodes.Status404NotFound, "no_token")
        };
    }

    static byte[] Digest(string value) => SHA256.HashData(Encoding.UTF8.GetBytes(value));

    C.ProviderTokenClient? Authenticate(string clientId, string clientSecret)
    {
        var clients = config.CurrentValue.ProviderTokenGrants?.Clients ?? [];
        var presented = Digest(clientSecret);
        C.ProviderTokenClient? matched = null;

        // Every configured client is compared, so the time taken does not reveal which identifiers exist.
        foreach (var client in clients)
        {
            var secretMatches = CryptographicOperations.FixedTimeEquals(presented, Digest(client.ClientSecret));
            if (secretMatches && !string.IsNullOrEmpty(client.ClientSecret) && string.Equals(client.ClientId, clientId, StringComparison.Ordinal))
            {
                matched = client;
            }
        }

        return matched;
    }
}

