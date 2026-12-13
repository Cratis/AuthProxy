// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteRoles.when_resolving;

/// <summary>
/// A Required authority decides for bearer callers as it does for browser sessions, and a refusal is not remembered.
/// </summary>
public class and_a_required_authority_refuses : given.a_service_with_a_role_authority
{
    RoleAuthorityAnswer _result;

    void Establish()
    {
        _authority.IdentityVerification = C.IdentityVerificationMode.Required;
        _answer = () => new HttpResponseMessage(HttpStatusCode.Forbidden);
    }

    async Task Because()
    {
        await Resolve(Caller());
        _result = await Resolve(Caller());
    }

    [Fact] void should_refuse_the_caller() => _result.IsRefused.ShouldBeTrue();
    [Fact] void should_name_the_authority() => _result.RefusedBy.ShouldEqual("main:identity");
    [Fact] void should_ask_again_rather_than_remember_the_refusal() => _requests.Count.ShouldEqual(2);
}
