// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

public class and_the_operator_lock_is_closed : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        _config.Rehearsals.Selection.Enabled = false;
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_production() => _forwarded.ShouldEqual(ForwardedRehearsal.Production);
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
    [Fact] void should_remove_the_selection() => Rehearsals.given.rehearsal_cookies.Deleted(_context, Cookies.Rehearsal).ShouldBeTrue();
    [Fact] void should_remove_the_overrides() => Rehearsals.given.rehearsal_cookies.Deleted(_context, Cookies.AvailabilityOverrides).ShouldBeTrue();
}
