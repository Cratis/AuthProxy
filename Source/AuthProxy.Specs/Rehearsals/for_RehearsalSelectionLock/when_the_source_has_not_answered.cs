// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock;

/// <summary>
/// Until the live source answers, the configured default applies.
/// </summary>
public class when_the_source_has_not_answered : given.a_selection_lock
{
    void Establish() => _config.Rehearsals.Selection.Enabled = true;

    [Fact] void should_answer_with_the_configured_default() => _lock.IsOpen.ShouldBeTrue();
    [Fact] void should_answer_from_the_configuration() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Configured);
}
