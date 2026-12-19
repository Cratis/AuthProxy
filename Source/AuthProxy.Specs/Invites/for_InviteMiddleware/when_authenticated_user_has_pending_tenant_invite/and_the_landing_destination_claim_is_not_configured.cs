// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware.when_authenticated_user_has_pending_tenant_invite;

public class and_the_landing_destination_claim_is_not_configured : given.a_pending_tenant_invite_with_a_landing_destination
{
    async Task Because() => await _middleware.InvokeAsync(_context);

    protected override string ConfiguredLandingClaim => string.Empty;

    [Fact] void should_call_next() => _nextCalled.ShouldBeTrue();
    [Fact] void should_not_redirect() => _context.Items.ContainsKey(InviteMiddleware.LobbyRedirectUrlItemKey).ShouldBeFalse();
}
