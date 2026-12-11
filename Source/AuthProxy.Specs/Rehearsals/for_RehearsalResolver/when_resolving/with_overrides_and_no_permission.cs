// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

public class with_overrides_and_no_permission : given.a_rehearsal_resolver
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedOverrides(_cookies, _context, Overrides);
        Answer(new(RehearsalConfirmationStatus.Confirmed, null, OverridePermission.None));
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_not_forward_the_overrides() => _forwarded.ForwardedOverrides.ShouldBeNull();
    [Fact] void should_forward_nothing() => _forwarded.IsEmpty.ShouldBeTrue();
    [Fact] void should_confirm_production() => _confirmations.Received(1).Confirm(_context, null, RehearsalConfirmationPurpose.Revalidate);
}
