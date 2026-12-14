// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Identity;

namespace Cratis.AuthProxy.Invites;

/// <summary>
/// Retires what was remembered about a person's identity once an invitation they completed changes what the
/// application answers for them.
/// </summary>
/// <remarks>
/// A signed-in person who opens an invitation link is resolved before the invitation is completed, and that answer
/// knows no invitation. It is remembered in a sealed cookie, in a readable cookie and in the proxy's memory, none of
/// which is asked again while it lasts. Without this the Lobby's first requests after the completion are answered
/// from it, report no invitation, and the person is told the invitation is no longer pending.
/// </remarks>
static class CompletedInvitationIdentity
{
    /// <summary>
    /// Forgets the remembered identity of the person who completed an invitation.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="principal">The person who completed the invitation, or <see langword="null"/> when they cannot be described.</param>
    public static void Forget(HttpContext context, ClientPrincipal? principal)
    {
        var resolver = context.RequestServices?.GetService<IIdentityDetailsResolver>();
        if (resolver is null)
        {
            return;
        }

        // Without a describable principal the account is unknown and only the caller's own cookies can be retired.
        resolver.Forget(context, principal ?? new ClientPrincipal());
    }
}
