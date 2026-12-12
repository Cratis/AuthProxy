// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// A 304 for a value AuthProxy never held confirms nothing.
/// </summary>
public class with_not_modified_and_no_live_value : given.a_selection_lock
{
    void Because() => _outcome = _lock.Apply(RehearsalSelectionPoll.NotModified);

    [Fact] void should_treat_it_as_a_failure() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.Failed);
    [Fact] void should_answer_from_the_configured_default() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Configured);
    [Fact] void should_keep_the_configured_default() => _lock.IsOpen.ShouldBeFalse();
}
