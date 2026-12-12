// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock;

/// <summary>
/// Without a configured live source, a live value held from before is not used.
/// </summary>
public class when_the_source_is_removed : given.a_selection_lock
{
    void Establish() => _lock.Apply(RehearsalSelectionPoll.Answered(true, 1));

    void Because() => _config.Rehearsals.Selection.Source = null;

    [Fact] void should_answer_with_the_configured_default() => _lock.IsOpen.ShouldBeFalse();
    [Fact] void should_answer_from_the_configuration() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Configured);
}
