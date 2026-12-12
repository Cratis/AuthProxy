// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// A fresh live value wins over the configured default.
/// </summary>
public class with_a_fresh_live_value : given.a_selection_lock
{
    void Because() => _outcome = _lock.Apply(RehearsalSelectionPoll.Answered(true, 1, "\"v1\""));

    [Fact] void should_take_it() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.Updated);
    [Fact] void should_open_the_lock() => _lock.IsOpen.ShouldBeTrue();
    [Fact] void should_answer_from_the_live_source() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Live);
    [Fact] void should_hold_the_entity_tag() => _lock.ETag.ShouldEqual("\"v1\"");
}
