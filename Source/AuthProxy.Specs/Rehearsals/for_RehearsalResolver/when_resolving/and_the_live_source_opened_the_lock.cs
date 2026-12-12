// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

/// <summary>
/// The live source opening the lock lets a selection be revalidated and forwarded, even though the configured default
/// is closed.
/// </summary>
public class and_the_live_source_opened_the_lock : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        _config.Rehearsals.Selection.Enabled = false;
        _config.Rehearsals.Selection.Source = Rehearsals.given.selection_lock.Source;
        _selectionLock.Apply(RehearsalSelectionPoll.Answered(true, 1));
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.None));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_the_rehearsal() => _forwarded.Rehearsal.ShouldEqual(Staging);
    [Fact] void should_revalidate_it() => _confirmations.Received(1).Confirm(_context, Staging, RehearsalConfirmationPurpose.Revalidate);
}
