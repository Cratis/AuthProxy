// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Defines the contract for remembering, across requests, that a principal was authorized in a tenant.
/// </summary>
/// <remarks>
/// Resolving identity details means calling <c language="text">/.cratis/me</c> on every configured service, and the answer
/// includes whether the caller is authorized at all. Doing that on every request would put a fan-out of
/// backend calls in front of every proxied request, so the outcome is remembered on the client — which
/// makes the remembered value an authorization decision travelling through the caller's own browser, and
/// therefore something the caller must not be able to write.
/// </remarks>
public interface IIdentityAuthorizationCache
{
    /// <summary>
    /// Records that the given principal's validated account binding was authorized in the given tenant.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>, whose response the record is written to.</param>
    /// <param name="principal">The authorized principal. Canonical principals bind provider, issuer, and subject; legacy principals bind the released user identifier.</param>
    /// <param name="tenantId">The tenant the principal was authorized in.</param>
    void Record(HttpContext context, ClientPrincipal principal, string tenantId);

    /// <summary>
    /// Records authorization and the Required services whose positive verdicts established it.
    /// </summary>
    /// <param name="context">The current response context.</param>
    /// <param name="principal">The authorized principal.</param>
    /// <param name="tenantId">The tenant the principal was authorized in.</param>
    /// <param name="verifiedRequiredServices">The Required services that verified this caller, not inferred from current configuration.</param>
    void Record(HttpContext context, ClientPrincipal principal, string tenantId, IReadOnlyCollection<string> verifiedRequiredServices);

    /// <summary>
    /// Records authorization, the Required verifiers that established it, and the digest of the roles resolved with it.
    /// </summary>
    /// <param name="context">The current response context.</param>
    /// <param name="principal">The authorized principal.</param>
    /// <param name="tenantId">The tenant the principal was authorized in.</param>
    /// <param name="verifiedRequiredServices">The Required services and role authorities that verified this caller.</param>
    /// <param name="rolesDigest">The digest of the roles the role sources added, or <see langword="null"/> when there are none.</param>
    /// <remarks>
    /// Only the digest is sealed. The roles themselves stay on the server, so neither the browser nor a stolen record
    /// can carry them.
    /// </remarks>
    void Record(HttpContext context, ClientPrincipal principal, string tenantId, IReadOnlyCollection<string> verifiedRequiredServices, string? rolesDigest);

    /// <summary>
    /// Determines whether the current request carries proof that this principal was already authorized in
    /// this tenant.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="principal">The principal whose validated canonical or legacy account binding is checked.</param>
    /// <param name="tenantId">The tenant to check.</param>
    /// <returns><see langword="true"/> when a valid, unexpired record for this principal and tenant is present; otherwise <see langword="false"/>.</returns>
    bool IsAuthorized(HttpContext context, ClientPrincipal principal, string tenantId);

    /// <summary>
    /// Determines whether the current request carries proof that this principal was already authorized in this tenant
    /// together with exactly the given roles.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="principal">The principal whose validated canonical or legacy account binding is checked.</param>
    /// <param name="tenantId">The tenant to check.</param>
    /// <param name="rolesDigest">The digest of the roles remembered on the server, or <see langword="null"/> when there are none.</param>
    /// <returns><see langword="true"/> when a valid record for this principal, tenant and roles digest is present; otherwise <see langword="false"/>.</returns>
    bool IsAuthorized(HttpContext context, ClientPrincipal principal, string tenantId, string? rolesDigest);

    /// <summary>
    /// Clears any recorded authorization from the response.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    void Clear(HttpContext context);
}
