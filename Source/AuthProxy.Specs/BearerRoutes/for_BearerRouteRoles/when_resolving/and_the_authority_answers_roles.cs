// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteRoles.when_resolving;

/// <summary>
/// On a bearer route the service's role authority is asked — never the service's own <c language="text">/.cratis/me</c> —
/// about the token's subject and tenant, and told the client the token was issued to.
/// </summary>
public class and_the_authority_answers_roles : given.a_service_with_a_role_authority
{
    RoleAuthorityAnswer _result;

    async Task Because() => _result = await Resolve(Caller());

    [Fact] void should_admit_the_caller() => _result.IsRefused.ShouldBeFalse();
    [Fact] void should_answer_the_roles() => _result.Roles.ShouldContainOnly(["Deployer"]);
    [Fact] void should_only_ask_the_authority() => _requests.Select(_ => _.RequestUri!.ToString()).ShouldContainOnly([_authority.Url]);
    [Fact] void should_present_the_token_subject() => _requests.Single().Headers.GetValues(Headers.PrincipalId).Single().ShouldEqual("subject-1");
    [Fact] void should_name_the_client() => _requests.Single().Headers.GetValues(Headers.ClientId).Single().ShouldEqual("deploy-bot");
    [Fact] void should_name_the_tenant() => _requests.Single().Headers.GetValues(Headers.TenantId).Single().ShouldEqual(TenantId);
}
