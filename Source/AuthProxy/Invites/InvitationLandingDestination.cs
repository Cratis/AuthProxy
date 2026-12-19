// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Invites;

/// <summary>
/// Decides whether a landing destination named by an invitation token is safe to send an invitee to.
/// </summary>
static class InvitationLandingDestination
{
    /// <summary>
    /// Determines whether a destination is a same-site relative path that is a sensible landing page.
    /// </summary>
    /// <param name="value">The destination named by the invitation token.</param>
    /// <returns><see langword="true"/> when the destination may be followed; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// Destinations under the invitation path would loop, because reopening a completed link redirects to the
    /// destination, and proxy-owned endpoints are not landing pages.
    /// </remarks>
    internal static bool IsAllowed(string value)
    {
        if (!RelativeRedirect.IsSameSiteRelative(value))
        {
            return false;
        }

        var end = value.IndexOfAny(['?', '#']);
        var path = new PathString(end < 0 ? value : value[..end]);
        return !path.StartsWithSegments(WellKnownPaths.InvitePathPrefix, StringComparison.OrdinalIgnoreCase)
            && !path.StartsWithSegments(WellKnownPaths.Cratis, StringComparison.OrdinalIgnoreCase);
    }
}
