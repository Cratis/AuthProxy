// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

/// <summary>
/// An on-behalf session runs in the rehearsal it was pinned to, like the tenant: whatever the browser selects
/// afterwards is not consulted, and no overrides travel with it.
/// </summary>
public class and_an_on_behalf_session_pins_a_rehearsal : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, "Other");
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        var now = DateTimeOffset.UtcNow;
        var session = new OnBehalfSession("session-1", new OnBehalfActor("aad", "user-id", "Actor"), "tenant-a", "represented", "issue-1", now, now.AddMinutes(30))
        {
            Rehearsal = Staging,
        };
        _context.SetOnBehalf(new OnBehalfContext(session, new ClientPrincipal { IdentityProvider = "aad", UserId = "represented", UserDetails = "Represented" }, "actor", Substitute.For<IOnBehalfAttestations>()));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_the_pinned_rehearsal() => _forwarded.Rehearsal.ShouldEqual(Staging);
    [Fact] void should_not_forward_overrides() => _forwarded.ForwardedOverrides.ShouldBeNull();
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
    [Fact] void should_leave_the_actors_cookies_alone() => _context.Response.Headers.SetCookie.Count.ShouldEqual(0);
}
