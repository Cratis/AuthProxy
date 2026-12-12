// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

public class with_overrides_and_widen_permission : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        Answer(new(RehearsalConfirmationStatus.Confirmed, null, OverridePermission.Widen));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_the_overrides() => _forwarded.ForwardedOverrides.ShouldEqual(Overrides);
    [Fact] void should_forward_the_widen_permission() => _forwarded.Permission.ShouldEqual(OverridePermission.Widen);
    [Fact] void should_stay_in_production() => _forwarded.Rehearsal.ShouldBeNull();
}
