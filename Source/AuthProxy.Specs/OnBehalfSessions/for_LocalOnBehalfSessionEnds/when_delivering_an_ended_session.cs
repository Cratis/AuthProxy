// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_LocalOnBehalfSessionEnds;

public class when_delivering_an_ended_session : Specification
{
    static readonly DateTimeOffset _endedAt = DateTimeOffset.UnixEpoch.AddHours(1);
    static readonly TimeSpan _lease = TimeSpan.FromSeconds(40);
    ManualTime _time;
    LocalOnBehalfSessionEnds _store;
    OnBehalfSession _session;

    async Task Establish()
    {
        _time = new(_endedAt);
        _store = new(_time, lease: _lease);
        _session = Sessions.At(_endedAt);
        await _store.TryRecordEnd(_session, OnBehalfSessionEndReason.EndedByActor, _endedAt, CancellationToken.None);
        await _store.Completed(_session.SessionId, false, CancellationToken.None);
    }

    [Fact]
    public async Task should_keep_the_original_reason_and_deadline_when_the_same_cookie_ends_again()
    {
        _time.Advance(TimeSpan.FromHours(24));
        (await _store.TryRecordEnd(_session, OnBehalfSessionEndReason.ActorChanged, _time.GetUtcNow(), CancellationToken.None)).ShouldBeFalse();
        var pending = (await _store.ClaimDue(1, CancellationToken.None)).Single();
        pending.Reason.ShouldEqual(OnBehalfSessionEndReason.EndedByActor);
        pending.EndedAt.ShouldEqual(_endedAt);
        pending.Attempts.ShouldEqual(1);
        OnBehalfEndRetryPolicy.IsExhausted(pending.EndedAt, _time.GetUtcNow()).ShouldBeTrue();
    }

    [Fact]
    public async Task should_only_lease_the_end_again_after_the_first_claim_expires()
    {
        _time.Advance(TimeSpan.FromSeconds(6));
        (await _store.ClaimDue(1, CancellationToken.None)).Count.ShouldEqual(1);
        (await _store.ClaimDue(1, CancellationToken.None)).ShouldBeEmpty();
        _time.Advance(_lease);
        (await _store.ClaimDue(1, CancellationToken.None)).Count.ShouldEqual(1);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task should_retain_the_marker_but_not_retry_after_acknowledgement_or_abandonment(bool acknowledged)
    {
        if (acknowledged)
        {
            await _store.Completed(_session.SessionId, true, CancellationToken.None);
        }
        else
        {
            await _store.Abandon(_session.SessionId, CancellationToken.None);
        }

        _time.Advance(TimeSpan.FromHours(24) + TimeSpan.FromMinutes(59));
        (await _store.ClaimDue(1, CancellationToken.None)).ShouldBeEmpty();
        (await _store.Find(_session.SessionId, CancellationToken.None)).Status.ShouldEqual(OnBehalfEndLookupStatus.Ended);
        _time.Advance(TimeSpan.FromMinutes(1));
        (await _store.Find(_session.SessionId, CancellationToken.None)).Status.ShouldEqual(OnBehalfEndLookupStatus.NotEnded);
    }
}
