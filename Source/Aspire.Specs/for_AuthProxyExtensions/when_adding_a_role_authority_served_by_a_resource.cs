// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire.for_AuthProxyExtensions;

/// <summary>
/// An authority served by a resource of the application model is reached on that resource's endpoint, usually plain HTTP
/// between containers, so run mode selects the profile under which AuthProxy accepts that.
/// </summary>
public class when_adding_a_role_authority_served_by_a_resource : given.an_auth_proxy_resource
{
    Dictionary<string, string> _environment;

    void Establish()
    {
        var identity = _builder.AddContainer("identity", "cratis/identity").WithHttpEndpoint(targetPort: 8080, name: "http");
        _resource.WithRoleAuthority("main", "identity", identity, ".cratis/access/product/me");
    }

    async Task Because() => _environment = await EnvironmentVariables();

    [Fact] void should_name_the_authority() => _environment["Cratis__AuthProxy__Services__main__RoleAuthorities__0__Name"].ShouldEqual("identity");
    [Fact] void should_address_the_resource() => _environment.ContainsKey("Cratis__AuthProxy__Services__main__RoleAuthorities__0__Url").ShouldBeTrue();
    [Fact] void should_select_the_local_development_profile() => _environment["Cratis__AuthProxy__Profile"].ShouldEqual("LocalDevelopment");
}
