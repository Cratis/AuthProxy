// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// A value with a higher version replaces the one held: here the live source closes the lock.
/// </summary>
public class with_a_newer_version : given.a_selection_lock
{
    void Establish()
    {
        _config.Rehearsals.Selection.Enabled = true;
        _lock.Apply(RehearsalSelectionPoll.Answered(true, 5));
    }

    void Because() => _outcome = _lock.Apply(RehearsalSelectionPoll.Answered(false, 6));

    [Fact] void should_take_it() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.Updated);
    [Fact] void should_close_the_lock_over_the_configured_default() => _lock.IsOpen.ShouldBeFalse();
}
