// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteRoles.when_resolving;

/// <summary>
/// A token is presented on every request, so the answer is remembered per subject, tenant, service and client for the
/// re-validation interval, and another client of the same subject is asked about separately.
/// </summary>
public class and_the_same_caller_presents_a_token_again : given.a_service_with_a_role_authority
{
    int _askedAfterTheSameCaller;
    RoleAuthorityAnswer _remembered;

    async Task Because()
    {
        await Resolve(Caller());
        _remembered = await Resolve(Caller());
        _askedAfterTheSameCaller = _requests.Count;
        await Resolve(Caller("another-client"));
    }

    [Fact] void should_ask_once_for_the_same_caller() => _askedAfterTheSameCaller.ShouldEqual(1);
    [Fact] void should_answer_the_remembered_roles() => _remembered.Roles.ShouldContainOnly(["Deployer"]);
    [Fact] void should_ask_again_for_another_client() => _requests.Count.ShouldEqual(2);
}
