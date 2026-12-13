// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Asks a service's role authorities which roles the caller of one of its bearer routes has.
/// </summary>
/// <param name="httpClientFactory">The HTTP client factory.</param>
/// <param name="signer">The per-flow forwarded-identity signer.</param>
/// <param name="cache">The memory cache the answers are remembered in.</param>
/// <param name="config">The auth proxy configuration, providing the re-validation interval.</param>
/// <param name="logger">The logger.</param>
/// <remarks>
/// A bearer token never grants a role by itself, and a bearer route never asks the service's own
/// <c language="text">/.cratis/me</c>. The service's role authorities are asked instead, about the token's subject and
/// tenant, and told the client the token was issued to, so an authority can grant roles to a person and to a machine
/// client alike. An answer is remembered per issuer, subject, tenant, service and client for the session's
/// re-validation interval, because a token is presented on every request and nothing ties those requests together the
/// way a browser session does.
/// </remarks>
public sealed class BearerRouteRoles(
    IHttpClientFactory httpClientFactory,
    IForwardedIdentitySigner signer,
    IMemoryCache cache,
    IOptionsMonitor<C.AuthProxy> config,
    ILogger<BearerRouteRoles> logger)
{
    /// <summary>
    /// The label a bearer caller is logged under; a token's subject is never logged.
    /// </summary>
    const string LogIdentifier = "bearer-route";

    readonly RoleAuthorityAsker _asker = new(new IdentityEndpointCaller(httpClientFactory, logger, signer), logger);

    /// <summary>
    /// Asks the service's role authorities about the caller of a bearer route.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="serviceName">The configured name of the route's service.</param>
    /// <param name="service">The route's service.</param>
    /// <param name="identity">What AuthProxy vouches for about the caller.</param>
    /// <returns>The roles the authorities contributed, or the authority that refused the caller.</returns>
    public async Task<RoleAuthorityAnswer> Resolve(HttpContext context, string serviceName, C.Service service, BearerForwardedIdentity identity)
    {
        if (service.RoleAuthorities.Count == 0)
        {
            return RoleAuthorityAnswer.Admitted([], []);
        }

        var key = new Key(
            identity.Principal.Claims.FirstOrDefault(_ => _.Type == BearerRouteClaims.Issuer)?.Value ?? identity.Principal.IdentityProvider,
            identity.Principal.UserId,
            identity.TenantId.ToUpperInvariant(),
            serviceName,
            identity.ClientId ?? string.Empty);

        if (cache.TryGetValue(key, out IReadOnlyList<string>? remembered) && remembered is not null)
        {
            return RoleAuthorityAnswer.Admitted(remembered, []);
        }

        var answer = await _asker.Ask(
            new RoleAuthorityQuestion(serviceName, service, identity.Principal, identity.TenantId, LogIdentifier)
            {
                ClientId = identity.ClientId,
                TrustedContext = identity.TrustedContext
            },
            context.RequestAborted);

        var lifetime = config.CurrentValue.Session.IdentityRevalidationInterval;
        if (!answer.IsRefused && lifetime > TimeSpan.Zero)
        {
            cache.Set(key, answer.Roles, lifetime);
        }

        return answer;
    }

    sealed record Key(string Issuer, string Subject, string TenantId, string Service, string ClientId);
}
