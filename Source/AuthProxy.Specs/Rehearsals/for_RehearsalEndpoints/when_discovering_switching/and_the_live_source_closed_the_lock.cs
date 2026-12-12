// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_discovering_switching;

/// <summary>
/// Discovery reports the lock the live source closed, even though the configured default is open.
/// </summary>
public class and_the_live_source_closed_the_lock : given.rehearsal_endpoints
{
    void Establish()
    {
        _config.Rehearsals.Selection.Source = Rehearsals.given.selection_lock.Source;
        _selectionLock.Apply(RehearsalSelectionPoll.Answered(false, 1));
        Get(WellKnownPaths.Switching);
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_report_which_lock_is_closed() => Body().GetProperty("rehearsal").GetString().ShouldEqual(RehearsalEndpoints.DisabledByOperator);
}
