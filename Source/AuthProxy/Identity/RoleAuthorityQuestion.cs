// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.OnBehalfSessions;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Describes what a service's role authorities are asked about.
/// </summary>
/// <param name="ServiceName">The configured name of the service.</param>
/// <param name="Service">The service, whose role authorities are asked in order.</param>
/// <param name="Principal">The principal presented to the authorities.</param>
/// <param name="TenantId">The tenant the caller acts in.</param>
/// <param name="LogIdentifier">The non-identifying label the caller is logged under.</param>
/// <param name="OnBehalf">The on-behalf session the request runs under, if any; the principal is then the represented user.</param>
public sealed record RoleAuthorityQuestion(
    string ServiceName,
    C.Service Service,
    ClientPrincipal Principal,
    string TenantId,
    string LogIdentifier,
    OnBehalfContext? OnBehalf = null)
{
    /// <summary>
    /// Gets the client a bearer token was issued to, for a request on a bearer route.
    /// </summary>
    public string? ClientId { get; init; }

    /// <summary>
    /// Gets independently verified grant evidence for a request on a bearer route.
    /// </summary>
    internal ForwardedIdentityTrustedContext? TrustedContext { get; init; }
}
