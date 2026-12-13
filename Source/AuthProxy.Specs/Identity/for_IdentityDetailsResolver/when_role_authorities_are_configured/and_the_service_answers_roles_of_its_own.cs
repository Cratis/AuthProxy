// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// A service's own <c language="text">/.cratis/me</c> never grants a role unless the deployment trusts it to, and then
/// only to that service.
/// </summary>
public class and_the_service_answers_roles_of_its_own : given.a_resolver_with_role_authorities
{
    const string ServiceAnswer = /*lang=json,strict*/ "{\"isAuthenticated\":true,\"isAuthorized\":true,\"roles\":[\"app-admin\"],\"details\":{}}";

    string[] _untrusted;
    string[] _trusted;
    string[] _reportsWhenTrusted;

    void Establish()
    {
        _answers[ServiceHost] = () => Response(HttpStatusCode.OK, ServiceAnswer);
        _answers[ReportsHost] = () => Response(HttpStatusCode.OK, ServiceAnswer);
    }

    async Task Because()
    {
        var (untrusted, _) = await Resolve();
        _untrusted = [.. ServiceRoles.For(untrusted, "main")];

        _service.TrustServiceRoles = true;
        var (trusted, _) = await Resolve();
        _trusted = [.. ServiceRoles.For(trusted, "main")];
        _reportsWhenTrusted = [.. ServiceRoles.For(trusted, "reports")];
    }

    [Fact] void should_not_add_the_service_role_by_default() => _untrusted.ShouldNotContain("app-admin");
    [Fact] void should_add_the_service_role_when_trusted() => _trusted.ShouldContain("app-admin");
    [Fact] void should_keep_the_authority_roles_when_trusted() => _trusted.ShouldContain("Maintainer");
    [Fact] void should_not_add_the_role_another_service_answered() => _reportsWhenTrusted.ShouldBeEmpty();
}
