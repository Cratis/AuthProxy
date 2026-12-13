// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.Arc.Identity;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// The sealed record carries only a digest of the roles. When the server no longer holds them — a restart, another
/// replica, an eviction — the record cannot stand in for them, so the authorities are asked again instead of the caller
/// being forwarded without roles.
/// </summary>
public class and_the_remembered_roles_are_gone : given.a_resolver_with_role_authorities
{
    int _askedForTheFirst;
    DefaultHttpContext _next;
    IdentityProviderResult _result;

    async Task Because()
    {
        var (first, _) = await Resolve();
        _askedForTheFirst = _requests.Count;
        ((MemoryCache)_memoryCache).Clear();
        (_next, _result) = await Resolve(SealedCookieIn(first));
    }

    [Fact] void should_authorize_the_caller() => _result.IsAuthorized.ShouldBeTrue();
    [Fact] void should_ask_the_authorities_again() => _requests.Skip(_askedForTheFirst).Select(_ => _.RequestUri!.Host).ShouldContain(IdentityHost);
    [Fact] void should_forward_the_roles_it_was_given_again() => ServiceRoles.For(_next, "main").ShouldContainOnly(["Auditor", "Maintainer", "Reader"]);
}
