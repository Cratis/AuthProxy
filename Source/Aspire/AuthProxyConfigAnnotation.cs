// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire;

/// <summary>
/// Annotation that tracks per-resource state used when building array-based AuthProxy configuration
/// (e.g. OIDC/OAuth providers, tenant resolution strategies).
/// </summary>
sealed class AuthProxyConfigAnnotation : IResourceAnnotation
{
    /// <summary>Gets or sets the number of OIDC providers that have been registered.</summary>
    public int OidcProviderCount { get; set; }

    /// <summary>Gets or sets the number of OAuth providers that have been registered.</summary>
    public int OAuthProviderCount { get; set; }

    /// <summary>Gets or sets the number of tenant resolution strategies that have been registered.</summary>
    public int TenantResolutionCount { get; set; }

    /// <summary>Gets or sets the number of invite claim-forwarding entries that have been registered.</summary>
    public int InviteClaimForwardingCount { get; set; }

    /// <summary>Gets or sets the number of proxy-wide claim requirements that have been registered.</summary>
    public int RequiredClaimCount { get; set; }

    /// <summary>Gets or sets the number of trusted proxies that have been declared.</summary>
    public int TrustedProxyCount { get; set; }

    /// <summary>
    /// Gets the number of anonymous paths registered per service key, so that repeated calls append
    /// rather than overwrite the indices an earlier call already wrote.
    /// </summary>
    public Dictionary<string, int> AnonymousPathCounts { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the next fresh-authentication rule index for each service.</summary>
    public Dictionary<string, int> FreshAuthenticationCounts { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the number of hosts registered per service key, so that repeated calls append rather than
    /// overwrite the indices an earlier call already wrote.
    /// </summary>
    public Dictionary<string, int> ServiceHostCounts { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the number of claim requirements registered per service key, so that repeated calls append
    /// rather than overwrite the indices an earlier call already wrote.
    /// </summary>
    public Dictionary<string, int> ServiceRequiredClaimCounts { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the number of role authorities registered per service key, so that repeated calls append in call order
    /// rather than overwrite the indices an earlier call already wrote.
    /// </summary>
    public Dictionary<string, int> ServiceRoleAuthorityCounts { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the backend resource registered for each service.</summary>
    public Dictionary<string, IResource> ServiceBackends { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the resource hosting each selectable-tenant endpoint.</summary>
    public Dictionary<int, IResource> TenantListResources { get; } = [];

    /// <summary>Gets the signed-forwarding pairing for each backend resource.</summary>
    public Dictionary<IResource, ForwardedIdentityPairing> ForwardedIdentityPairings { get; } = new(ReferenceEqualityComparer.Instance);
}
