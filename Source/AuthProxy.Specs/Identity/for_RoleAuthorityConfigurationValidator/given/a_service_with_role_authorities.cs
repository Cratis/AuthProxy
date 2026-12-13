// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.given;

/// <summary>
/// A deployment whose one service declares the role authorities a spec gives it.
/// </summary>
public class a_service_with_role_authorities : Specification
{
    protected C.AuthProxy _config;
    protected ValidateOptionsResult _result;

    void Establish() => _config = new C.AuthProxy
    {
        Services = new Dictionary<string, C.Service>
        {
            ["main"] = new() { Backend = new C.ServiceEndpoint { BaseUrl = "https://backend.example.com" } }
        }
    };

    /// <summary>
    /// Validates the deployment with the given authorities on its service.
    /// </summary>
    /// <param name="authorities">The authorities.</param>
    protected void Validate(params C.RoleAuthority[] authorities)
    {
        _config.Services["main"].RoleAuthorities = authorities;
        _result = new RoleAuthorityConfigurationValidator().Validate(null, _config);
    }

    /// <summary>
    /// Creates an authority.
    /// </summary>
    /// <param name="url">Its address.</param>
    /// <param name="name">Its name.</param>
    /// <returns>The authority.</returns>
    protected static C.RoleAuthority Authority(string url = "https://identity.example.com/.cratis/access/product/me", string name = "identity") =>
        new() { Name = name, Url = url };
}
