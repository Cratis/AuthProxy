// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Lets one bearer token work in every organization a person belongs to, with AuthProxy deciding which one a request is for.
/// </summary>
/// <remarks>
/// The token names only the product (its tenant claim is the realm). For each request AuthProxy asks the service's
/// <see cref="Endpoint"/> which organizations the token's person belongs to and which is their default, takes the organization
/// the request names in <see cref="Header"/> (or the default), refuses one the person is not a member of, and forwards the
/// chosen one as the request's tenant. The service never sees a tenant it was not told by AuthProxy.
/// </remarks>
public class BearerRouteOrganizations
{
    /// <summary>The header that names the organization when <see cref="Header"/> is unset.</summary>
    public const string DefaultHeader = "X-Organization";

    /// <summary>The longest a membership answer is reused when <see cref="CacheSeconds"/> is unset.</summary>
    public const int DefaultCacheSeconds = 30;

    /// <summary>
    /// Gets or sets the path, on the service's backend, that answers the person's organizations. The request carries the same
    /// signed identity headers a forwarded request does. It answers <c language="text">{"default":"id","organizations":[{"id":"...","name":"..."}]}</c>.
    /// </summary>
    public string Endpoint { get; set; } = string.Empty;

    /// <summary>Gets or sets the request header that names the organization. Defaults to <see cref="DefaultHeader"/>.</summary>
    public string Header { get; set; } = DefaultHeader;

    /// <summary>Gets or sets how long, in seconds, one answer is reused. Zero asks on every request. Defaults to <see cref="DefaultCacheSeconds"/>.</summary>
    public int CacheSeconds { get; set; } = DefaultCacheSeconds;
}
