// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_resolving;

public class and_the_session_store_is_unavailable : an_unavailable_end_store
{
    [Theory]
    [InlineData(Sessions.ActorSubject, OnBehalfResolutionStatus.Unavailable)]
    [InlineData("another-actor", OnBehalfResolutionStatus.None)]
    public async Task should_never_reuse_a_grant(string actor, OnBehalfResolutionStatus status)
    {
        var session = Sessions.At(_start);
        Carry(session);
        _context.User = Sessions.ActorPrincipal(actor);
        _ledger.Remember(session.SessionId, OnBehalfGrant.Live(_start.AddHours(1), Sessions.Represented()), _start.AddMinutes(1));

        (await _sessions.Resolve(_context)).Status.ShouldEqual(status);
        SetCookie.ShouldBeEmpty();
        await _grants.DidNotReceive().Check(Arg.Any<OnBehalfSession>(), Arg.Any<ClientPrincipal>(), Arg.Any<CancellationToken>());
    }
}
