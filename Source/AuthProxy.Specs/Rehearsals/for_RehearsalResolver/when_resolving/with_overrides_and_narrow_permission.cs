// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

public class with_overrides_and_narrow_permission : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.Narrow));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_the_overrides() => _forwarded.ForwardedOverrides.ShouldEqual(Overrides);
    [Fact] void should_forward_the_narrow_permission() => _forwarded.Permission.ShouldEqual(OverridePermission.Narrow);
    [Fact] void should_forward_the_rehearsal() => _forwarded.Rehearsal.ShouldEqual(Staging);
}
