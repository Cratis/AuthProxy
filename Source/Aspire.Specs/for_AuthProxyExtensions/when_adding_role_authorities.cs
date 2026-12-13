// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire.for_AuthProxyExtensions;

/// <summary>
/// Role authorities are asked in the order they are added, so each call appends to its service's list rather than
/// overwriting an earlier one, and an authority that states no mode only contributes roles.
/// </summary>
public class when_adding_role_authorities : given.an_auth_proxy_resource
{
    const string Prefix = "Cratis__AuthProxy__Services__main__RoleAuthorities";

    Dictionary<string, string> _environment;

    void Establish()
    {
        _resource.WithRoleAuthority("main", "identity", "https://identity.example.com/.cratis/access/product/me");
        _resource.WithRoleAuthority("main", "legacy", "https://legacy.example.com/roles", IdentityVerificationMode.Required, TimeSpan.FromSeconds(3));
        _resource.WithRoleAuthority("other", "identity", "https://identity.example.com/.cratis/access/other/me");
    }

    async Task Because() => _environment = await EnvironmentVariables();

    [Fact] void should_add_the_first_authority_first() => _environment[$"{Prefix}__0__Name"].ShouldEqual("identity");
    [Fact] void should_add_its_address() => _environment[$"{Prefix}__0__Url"].ShouldEqual("https://identity.example.com/.cratis/access/product/me");
    [Fact] void should_default_to_best_effort() => _environment[$"{Prefix}__0__IdentityVerification"].ShouldEqual("BestEffort");
    [Fact] void should_leave_the_timeout_to_the_proxy_when_none_is_given() => _environment.ContainsKey($"{Prefix}__0__Timeout").ShouldBeFalse();
    [Fact] void should_append_the_second_authority() => _environment[$"{Prefix}__1__Name"].ShouldEqual("legacy");
    [Fact] void should_declare_a_required_mode() => _environment[$"{Prefix}__1__IdentityVerification"].ShouldEqual("Required");
    [Fact] void should_declare_a_given_timeout() => _environment[$"{Prefix}__1__Timeout"].ShouldEqual("00:00:03");
    [Fact] void should_count_the_authorities_of_each_service_apart() => _environment["Cratis__AuthProxy__Services__other__RoleAuthorities__0__Name"].ShouldEqual("identity");
}
