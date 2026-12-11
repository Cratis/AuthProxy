// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

public class and_the_application_confirms_the_selection : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, "staging");
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.None));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_the_rehearsal_as_the_application_spells_it() => _forwarded.Rehearsal.ShouldEqual(Staging);
    [Fact] void should_revalidate_the_selection() => _confirmations.Received(1).Confirm(_context, "staging", RehearsalConfirmationPurpose.Revalidate);
}
