// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware.when_authenticated_user_has_pending_tenant_invite;

public class and_tenant_matches_with_destination_lobby_and_a_landing_destination : given.a_pending_tenant_invite_with_a_landing_destination
{
    async Task Because() => await _middleware.InvokeAsync(_context);

    protected override C.InvitationCompletionDestination MatchingDestination => C.InvitationCompletionDestination.Lobby;

    [Fact] void should_redirect_to_the_lobby() => _context.Items[InviteMiddleware.LobbyRedirectUrlItemKey].ShouldEqual(LobbyUrl);
}
