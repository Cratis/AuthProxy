// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Defines constants used by bearer routes.
/// </summary>
public static class BearerRouteDefaults
{
    /// <summary>
    /// The name of the HTTP client used to read issuer metadata and signing keys.
    /// </summary>
    public const string MetadataHttpClientName = "Cratis.AuthProxy.BearerRoutes.Metadata";

    /// <summary>
    /// The name of the HTTP client used to ask an issuer's introspection endpoint about a token.
    /// </summary>
    public const string IntrospectionHttpClientName = "Cratis.AuthProxy.BearerRoutes.Introspection";

    /// <summary>The non-redirecting HTTP client used only for configured Identity token exchange.</summary>
    public const string TokenExchangeHttpClientName = "Cratis.AuthProxy.BearerRoutes.TokenExchange";

    /// <summary>
    /// The JWT signing algorithms accepted on a bearer route. Symmetric algorithms and <c language="text">none</c> are
    /// never accepted.
    /// </summary>
    public static readonly IReadOnlyList<string> AllowedAlgorithms = ["RS256", "ES256"];

    /// <summary>
    /// The <see cref="HttpContext.Items"/> key holding the <see cref="BearerForwardedIdentity"/> of a request
    /// authenticated on a bearer route. Absent for everything else, including a protected-resource metadata request.
    /// </summary>
    internal const string ForwardedIdentityItemKey = "Cratis.AuthProxy.BearerRoutes.ForwardedIdentity";

    /// <summary>
    /// The <see cref="HttpContext.Items"/> key marking a request whose credential is handed on to the service as
    /// presented, because the service is the one that verifies it.
    /// </summary>
    internal const string PassThroughAuthorizationItemKey = "Cratis.AuthProxy.BearerRoutes.PassThroughAuthorization";

    /// <summary>The service selected by the bearer route.</summary>
    internal const string ServiceItemKey = "Cratis.AuthProxy.BearerRoutes.Service";

    /// <summary>The options snapshot used to select and authenticate the bearer route.</summary>
    internal static readonly object OptionsSnapshotItemKey = new();
}
