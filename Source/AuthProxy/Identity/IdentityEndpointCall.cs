// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.OnBehalfSessions;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Describes one call to a service's identity endpoint.
/// </summary>
/// <param name="ServiceName">The configured name of the service being called.</param>
/// <param name="BaseUrl">The service's backend base URL.</param>
/// <param name="Principal">The enriched principal to present to the service.</param>
/// <param name="TenantId">The tenant the caller is acting in.</param>
/// <param name="LogIdentifier">The non-identifying label used when logging about this caller.</param>
/// <param name="Timeout">How long to wait for an answer. Non-positive leaves the wait unbounded.</param>
/// <param name="DenialWillBeLogged">Whether the resolver will log failures as Required denials.</param>
/// <param name="OnBehalf">The active on-behalf session the call is made for, if any.</param>
public readonly record struct IdentityEndpointCall(
    string ServiceName,
    string BaseUrl,
    ClientPrincipal Principal,
    string TenantId,
    string LogIdentifier,
    TimeSpan Timeout,
    bool DenialWillBeLogged = false,
    OnBehalfContext? OnBehalf = null)
{
    /// <summary>
    /// Gets the role authority of the service the call is made to, or <see langword="null"/> for the service's own
    /// <c language="text">/.cratis/me</c>.
    /// </summary>
    /// <remarks>
    /// An authority is asked at its own absolute URL rather than at the well-known path under
    /// <see cref="BaseUrl"/>, and the call is signed with the authority's own settings.
    /// </remarks>
    public Configuration.RoleAuthority? RoleAuthority { get; init; }

    /// <summary>
    /// Gets the client a bearer token was issued to, sent to a role authority as <see cref="Headers.ClientId"/>.
    /// </summary>
    public string? ClientId { get; init; }

    /// <summary>
    /// Gets the label the call is logged under: the service, and the authority when there is one.
    /// </summary>
    public string Label => RoleAuthority is null ? ServiceName : $"{ServiceName}:{RoleAuthority.Name}";

    /// <summary>
    /// Gets the address the call is sent to.
    /// </summary>
    public string Address => RoleAuthority?.Url ?? (BaseUrl.TrimEnd('/') + WellKnownPaths.IdentityDetails);

    /// <summary>
    /// Gets the forwarded-identity flow the call is signed under.
    /// </summary>
    public ForwardedIdentitySigningTarget SigningTarget => RoleAuthority is null
        ? new(ForwardedIdentityFlow.IdentityDetails, ServiceName)
        : new(ForwardedIdentityFlow.RoleAuthority, ServiceName) { RoleAuthority = RoleAuthority.Name };

    /// <summary>
    /// Gets independently verified grant evidence for the call, when the caller is not a browser session.
    /// </summary>
    internal ForwardedIdentityTrustedContext? TrustedContext { get; init; }
}
