// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.Arc.Identity;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// The sealed record stands in for asking again, and the roles it was sealed with are served from the server, so the
/// next request is forwarded with the same roles and nobody is asked.
/// </summary>
public class and_the_sealed_record_is_presented_again : given.a_resolver_with_role_authorities
{
    int _askedForTheFirst;
    DefaultHttpContext _next;
    IdentityProviderResult _result;

    async Task Because()
    {
        var (first, _) = await Resolve();
        _askedForTheFirst = _requests.Count;
        (_next, _result) = await Resolve(SealedCookieIn(first));
    }

    [Fact] void should_authorize_the_caller() => _result.IsAuthorized.ShouldBeTrue();
    [Fact] void should_ask_nobody_again() => _requests.Count.ShouldEqual(_askedForTheFirst);
    [Fact] void should_forward_the_remembered_roles() => ServiceRoles.For(_next, "main").ShouldContainOnly(["Auditor", "Maintainer", "Reader"]);
}
