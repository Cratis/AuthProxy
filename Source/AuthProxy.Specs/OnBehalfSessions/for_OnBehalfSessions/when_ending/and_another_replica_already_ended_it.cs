// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_ending;

public class and_another_replica_already_ended_it : a_session_coordinator
{
    OnBehalfEndStatus _result;

    protected override IOnBehalfSessionEnds CreateStore() => Substitute.For<IOnBehalfSessionEnds>();

    void Establish() => Carry(Sessions.At(_start));

    async Task Because() => _result = await _sessions.End(_context, OnBehalfSessionEndReason.EndedByActor);

    [Fact] void should_report_it_ended() => _result.ShouldEqual(OnBehalfEndStatus.Ended);
    [Fact] void should_remove_the_cookie() => SetCookie.ShouldContain($"{Cookies.OnBehalf}=;");
    [Fact] async Task should_not_send_another_end() => await _notifier.DidNotReceive().Ended(Arg.Any<OnBehalfSession>(), Arg.Any<OnBehalfSessionEndReason>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>());
}
