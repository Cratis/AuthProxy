// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_resolving;

public class and_the_session_ends_during_a_grant_check : a_session_coordinator
{
    readonly TaskCompletionSource<OnBehalfGrant> _answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
    OnBehalfResolution _result;

    void Establish()
    {
        Carry(Sessions.At(_start));
        _grants.Check(Arg.Any<OnBehalfSession>(), Arg.Any<ClientPrincipal>(), Arg.Any<CancellationToken>()).Returns(_answer.Task);
    }

    async Task Because()
    {
        var resolving = _sessions.Resolve(_context);
        var ending = new DefaultHttpContext { User = _context.User };
        ending.Request.Headers.Cookie = _context.Request.Headers.Cookie;
        await _sessions.End(ending, OnBehalfSessionEndReason.EndedByActor);
        _answer.SetResult(OnBehalfGrant.Live(_start.AddHours(2), Sessions.Represented()));
        _result = await resolving;
    }

    [Fact] void should_refuse_even_though_the_grant_is_live() => _result.Status.ShouldEqual(OnBehalfResolutionStatus.Ended);
    [Fact] void should_keep_the_recorded_reason() => _result.Reason.ShouldEqual(OnBehalfSessionEndReason.EndedByActor);
}
