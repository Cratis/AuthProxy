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
    /// Deliberately strict rather than clever: only plain printable ASCII is accepted, with no percent-encoding and
    /// no fragment, so no later stage (URI normalization, header writing, the proxy's own path decoding) can
    /// reinterpret it. No path segment may be a dot segment. Destinations under the invitation path would loop,
    /// because reopening a completed link redirects to the destination, and proxy-owned endpoints are not landing pages.
    /// </remarks>
    internal static bool IsAllowed(string value)
    {
        if (!RelativeRedirect.IsSameSiteRelative(value) || !IsPlainPrintableAscii(value))
        {
            return false;
        }

        var end = value.IndexOf('?');
        var path = end < 0 ? value : value[..end];
        var pathString = new PathString(path);
        return !path.Split('/').Any(segment => segment == "." || segment == "..")
            && !pathString.StartsWithSegments(WellKnownPaths.InvitePathPrefix, StringComparison.OrdinalIgnoreCase)
            && !pathString.StartsWithSegments(WellKnownPaths.Cratis, StringComparison.OrdinalIgnoreCase);
    }

    static bool IsPlainPrintableAscii(string value) =>
        value.All(character => character is >= '\u0021' and <= '\u007E' && character != '#' && character != '%');
}
