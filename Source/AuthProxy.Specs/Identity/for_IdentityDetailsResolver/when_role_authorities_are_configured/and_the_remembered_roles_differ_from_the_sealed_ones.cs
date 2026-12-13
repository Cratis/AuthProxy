// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// A record only stands in for the roles it was sealed with. When the roles the server holds for the caller are other
/// roles — resolved since, for another browser of the same caller — the record proves nothing about them, and the caller
/// is resolved again.
/// </summary>
public class and_the_remembered_roles_differ_from_the_sealed_ones : given.a_resolver_with_role_authorities
{
    int _askedBeforePresenting;
    DefaultHttpContext _presented;

    async Task Because()
    {
        var (sealedWithTheOldRoles, _) = await Resolve();
        _answers[IdentityHost] = () => Roles("Owner");
        await Resolve();
        _askedBeforePresenting = _requests.Count;
        (_presented, _) = await Resolve(SealedCookieIn(sealedWithTheOldRoles));
    }

    [Fact] void should_ask_again() => _requests.Count.ShouldBeGreaterThan(_askedBeforePresenting);
    [Fact] void should_forward_the_current_roles() => ServiceRoles.For(_presented, "main").ShouldContainOnly(["Auditor", "Owner", "Reader"]);
}
