// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

/// <summary>
/// The live source closing the lock fails the revalidation of an existing selection, even though the configured default
/// is open: the request runs in production and the selection is removed.
/// </summary>
public class and_the_live_source_closed_the_lock : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        _config.Rehearsals.Selection.Source = Rehearsals.given.selection_lock.Source;
        _selectionLock.Apply(RehearsalSelectionPoll.Answered(false, 1));
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.Widen));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_production() => _forwarded.ShouldEqual(ForwardedRehearsal.Production);
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
    [Fact] void should_remove_the_selection() => Rehearsals.given.rehearsal_cookies.Deleted(_context, Cookies.Rehearsal).ShouldBeTrue();
    [Fact] void should_remove_the_overrides() => Rehearsals.given.rehearsal_cookies.Deleted(_context, Cookies.AvailabilityOverrides).ShouldBeTrue();
}
