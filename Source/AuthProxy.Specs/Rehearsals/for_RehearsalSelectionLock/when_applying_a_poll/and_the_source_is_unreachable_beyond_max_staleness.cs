// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// Once the source has not been reached for longer than MaxStaleness, the configured default applies again.
/// </summary>
public class and_the_source_is_unreachable_beyond_max_staleness : given.a_selection_lock
{
    void Establish()
    {
        _lock.Apply(RehearsalSelectionPoll.Answered(true, 1));
        _time.Advance(MaxStaleness + TimeSpan.FromSeconds(1));
    }

    void Because() => _outcome = _lock.Apply(RehearsalSelectionPoll.Failed);

    [Fact] void should_fall_back_to_the_configured_default() => _lock.IsOpen.ShouldBeFalse();
    [Fact] void should_answer_from_the_fallback() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Fallback);
}
