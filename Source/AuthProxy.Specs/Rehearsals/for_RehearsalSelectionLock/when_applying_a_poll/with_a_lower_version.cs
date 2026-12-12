// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.when_applying_a_poll;

/// <summary>
/// A value with a lower version than the last one seen is ignored, so an old answer cannot reopen or close the lock.
/// </summary>
public class with_a_lower_version : given.a_selection_lock
{
    void Establish() => _lock.Apply(RehearsalSelectionPoll.Answered(true, 5, "\"v5\""));

    void Because() => _outcome = _lock.Apply(RehearsalSelectionPoll.Answered(false, 4, "\"v4\""));

    [Fact] void should_ignore_it() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.OlderVersion);
    [Fact] void should_keep_the_newer_value() => _lock.IsOpen.ShouldBeTrue();
    [Fact] void should_keep_the_entity_tag_of_the_newer_value() => _lock.ETag.ShouldEqual("\"v5\"");
}
