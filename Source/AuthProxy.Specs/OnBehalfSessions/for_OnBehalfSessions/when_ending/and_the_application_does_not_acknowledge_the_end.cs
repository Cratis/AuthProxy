// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_ending;

public class and_the_application_does_not_acknowledge_the_end : a_session_coordinator
{
    OnBehalfEndStatus _result;

    void Establish()
    {
        Carry(Sessions.At(_start));
        _notifier.Ended(Arg.Any<OnBehalfSession>(), Arg.Any<OnBehalfSessionEndReason>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(false);
    }

    async Task Because() => _result = await _sessions.End(_context, OnBehalfSessionEndReason.EndedByActor);

    [Fact] void should_report_it_ended_without_acknowledgement() => _result.ShouldEqual(OnBehalfEndStatus.EndedWithoutNotification);

    [Fact]
    public async Task should_make_the_end_due_for_delivery_after_the_first_retry_delay()
    {
        _time.Advance(TimeSpan.FromSeconds(3));
        (await _ends.ClaimDue(1, CancellationToken.None)).ShouldBeEmpty();
        _time.Advance(TimeSpan.FromSeconds(3));
        var pending = (await _ends.ClaimDue(1, CancellationToken.None)).Single();
        pending.EndedAt.ShouldEqual(_start);
        pending.Reason.ShouldEqual(OnBehalfSessionEndReason.EndedByActor);
    }
}
