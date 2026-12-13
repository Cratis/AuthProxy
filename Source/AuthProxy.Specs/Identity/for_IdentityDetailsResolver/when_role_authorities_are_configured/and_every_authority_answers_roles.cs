// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.Arc.Identity;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// A service's role authorities are asked after the services, in the order they are configured, and what they answer
/// together — each role once — is added for that service only. The readable cookie keeps the session's own roles.
/// </summary>
public class and_every_authority_answers_roles : given.a_resolver_with_role_authorities
{
    DefaultHttpContext _context;
    IdentityProviderResult _result;

    async Task Because() => (_context, _result) = await Resolve();

    [Fact] void should_authorize_the_caller() => _result.IsAuthorized.ShouldBeTrue();
    [Fact] void should_ask_every_service_and_authority_once() => HostsAsked().ShouldContainOnly([ServiceHost, ReportsHost, IdentityHost, ExtraHost]);
    [Fact] void should_ask_the_first_authority_before_the_second() => Array.IndexOf(HostsAsked(), IdentityHost).ShouldBeLessThan(Array.IndexOf(HostsAsked(), ExtraHost));
    [Fact] void should_ask_the_services_first() => Array.IndexOf(HostsAsked(), ReportsHost).ShouldBeLessThan(Array.IndexOf(HostsAsked(), IdentityHost));
    [Fact] void should_add_every_role_the_authorities_answered_once() => ServiceRoles.For(_context, "main").ShouldContainOnly(["Auditor", "Maintainer", "Reader"]);
    [Fact] void should_add_no_role_for_another_service() => ServiceRoles.For(_context, "reports").ShouldBeEmpty();
    [Fact] void should_keep_the_session_roles_in_the_result() => _result.Roles.ShouldContainOnly(_sessionRoles);
    [Fact] void should_keep_the_added_roles_out_of_the_readable_cookie() => ReadableCookieRoles(_context).ShouldContainOnly(_sessionRoles);
    [Fact] void should_ask_the_authority_at_its_own_address() => RequestTo(IdentityHost).RequestUri!.AbsolutePath.ShouldEqual("/.cratis/access/product/me");
    [Fact] void should_present_the_caller_to_the_authority() => RequestTo(IdentityHost).Headers.GetValues(Headers.PrincipalId).Single().ShouldEqual("user-1");
    [Fact] void should_name_the_tenant_to_the_authority() => RequestTo(IdentityHost).Headers.GetValues(Headers.TenantId).Single().ShouldEqual(TenantId);
}
