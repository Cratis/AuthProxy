// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock;

/// <summary>
/// Resetting forgets the live value, its version and its entity tag, so a new source starts from the configured default.
/// </summary>
public class when_resetting : given.a_selection_lock
{
    void Establish() => _lock.Apply(RehearsalSelectionPoll.Answered(true, 9, "\"v9\""));

    void Because()
    {
        _lock.Reset();
        _outcome = _lock.Apply(RehearsalSelectionPoll.Answered(false, 1));
    }

    [Fact] void should_accept_a_lower_version_from_the_new_source() => _outcome.ShouldEqual(RehearsalSelectionPollOutcome.Updated);
    [Fact] void should_answer_with_the_new_value() => _lock.IsOpen.ShouldBeFalse();
    [Fact] void should_forget_the_entity_tag() => _lock.ETag.ShouldBeNull();
}
