// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

/// <summary>
/// A selection that cannot be confirmed is never forwarded: the request falls back to production, and the selection
/// stays so the next request can confirm it once the application answers again.
/// </summary>
public class and_the_application_does_not_answer : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        Answer(RehearsalConfirmation.Unavailable);
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_fall_back_to_production() => _forwarded.ShouldEqual(ForwardedRehearsal.Production);
    [Fact] void should_keep_the_selection() => Rehearsals.given.rehearsal_cookies.Deleted(_context, Cookies.Rehearsal).ShouldBeFalse();
}
