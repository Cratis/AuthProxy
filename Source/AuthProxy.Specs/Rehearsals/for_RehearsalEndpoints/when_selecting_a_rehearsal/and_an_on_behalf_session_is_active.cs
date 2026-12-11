// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

public class and_an_on_behalf_session_is_active : given.rehearsal_endpoints
{
    void Establish()
    {
        Post(WellKnownPaths.SelectRehearsal, """{ "rehearsal": "Staging" }""");
        var now = DateTimeOffset.UtcNow;
        var session = new OnBehalfSession("session-1", new OnBehalfActor("aad", "user-id", "Actor"), "tenant-a", "represented", "issue-1", now, now.AddMinutes(30));
        _context.SetOnBehalf(new OnBehalfContext(session, new ClientPrincipal { IdentityProvider = "aad", UserId = "represented", UserDetails = "Represented" }, "actor", Substitute.For<IOnBehalfAttestations>()));
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse_because_the_session_pins_the_rehearsal() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status409Conflict);
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
