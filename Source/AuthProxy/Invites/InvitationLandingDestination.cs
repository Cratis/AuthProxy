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
    /// Deliberately strict rather than clever: only printable ASCII is accepted (anything else must be
    /// percent-encoded), fragments are not supported, a path may only percent-encode with <c language="text">%HH</c>
    /// and never a slash, backslash or dot, and no path segment may be a dot segment. Destinations under the invitation
    /// path would loop, because reopening a completed link redirects to the destination, and proxy-owned endpoints are
    /// not landing pages; both are refused whether spelled raw or percent-encoded.
    /// </remarks>
    internal static bool IsAllowed(string value)
    {
        if (!RelativeRedirect.IsSameSiteRelative(value) || !IsPrintableAsciiWithoutFragment(value))
        {
            return false;
        }

        var end = value.IndexOf('?');
        var rawPath = end < 0 ? value : value[..end];
        if (!HasOnlySafePercentEncoding(rawPath))
        {
            return false;
        }

        var decodedPath = Uri.UnescapeDataString(rawPath);
        return !decodedPath.Split('/').Any(segment => segment == "." || segment == "..")
            && !IsReserved(rawPath)
            && !IsReserved(decodedPath);
    }

    static bool IsPrintableAsciiWithoutFragment(string value) =>
        value.All(character => character is >= '\u0021' and <= '\u007E' && character != '#');

    static bool HasOnlySafePercentEncoding(string path)
    {
        for (var index = 0; index < path.Length; index++)
        {
            if (path[index] != '%')
            {
                continue;
            }

            if (index + 2 >= path.Length)
            {
                return false;
            }

            var hex = path.AsSpan(index + 1, 2);
            if (!Uri.IsHexDigit(hex[0]) || !Uri.IsHexDigit(hex[1]))
            {
                return false;
            }

            if (hex.Equals("2F", StringComparison.OrdinalIgnoreCase)
                || hex.Equals("5C", StringComparison.OrdinalIgnoreCase)
                || hex.Equals("2E", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            index += 2;
        }

        return true;
    }

    static bool IsReserved(string path)
    {
        var pathString = new PathString(path);
        return pathString.StartsWithSegments(WellKnownPaths.InvitePathPrefix, StringComparison.OrdinalIgnoreCase)
            || pathString.StartsWithSegments(WellKnownPaths.Cratis, StringComparison.OrdinalIgnoreCase);
    }
}
