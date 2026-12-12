// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// A 304 confirms the live value held, so it stays fresh for another MaxStaleness.
/// </summary>
public class with_not_modified : given.a_selection_lock
{
    void Establish()
    {
        _lock.Apply(RehearsalSelectionPoll.Answered(true, 1, "\"v1\""));
        _time.Advance(MaxStaleness - TimeSpan.FromMinutes(1));
    }

    void Because()
    {
        _outcome = _lock.Apply(RehearsalSelectionPoll.NotModified);
        _time.Advance(MaxStaleness - TimeSpan.FromMinutes(1));
    }

    [Fact] void should_confirm_the_live_value() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.NotModified);
    [Fact] void should_keep_it_fresh() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Live);
    [Fact] void should_keep_it() => _lock.IsOpen.ShouldBeTrue();
    [Fact] void should_keep_the_entity_tag() => _lock.ETag.ShouldEqual("\"v1\"");
}
