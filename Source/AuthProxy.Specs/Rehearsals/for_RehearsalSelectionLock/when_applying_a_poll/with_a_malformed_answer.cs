// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// An answer that is not a live value is ignored and does not refresh the value held.
/// </summary>
public class with_a_malformed_answer : given.a_selection_lock
{
    void Establish()
    {
        _lock.Apply(RehearsalSelectionPoll.Answered(true, 1));
        _time.Advance(MaxStaleness - TimeSpan.FromMinutes(1));
    }

    void Because()
    {
        _outcome = _lock.Apply(RehearsalSelectionPoll.Malformed);
        _time.Advance(TimeSpan.FromMinutes(2));
    }

    [Fact] void should_ignore_it() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.Malformed);
    [Fact] void should_not_count_it_as_reaching_the_source() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Fallback);
}
