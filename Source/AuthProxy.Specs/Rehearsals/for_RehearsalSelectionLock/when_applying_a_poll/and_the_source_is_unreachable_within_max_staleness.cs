// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// While the source cannot be reached, the last live value is kept until MaxStaleness has passed.
/// </summary>
public class and_the_source_is_unreachable_within_max_staleness : given.a_selection_lock
{
    void Establish()
    {
        _lock.Apply(RehearsalSelectionPoll.Answered(true, 1));
        _time.Advance(MaxStaleness - TimeSpan.FromSeconds(1));
    }

    void Because() => _outcome = _lock.Apply(RehearsalSelectionPoll.Failed);

    [Fact] void should_report_the_failure() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.Failed);
    [Fact] void should_keep_the_last_live_value() => _lock.IsOpen.ShouldBeTrue();
    [Fact] void should_still_answer_from_the_live_source() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Live);
}
