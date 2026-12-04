// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.ErrorPages;

/// <summary>
/// Encodes the values a static error page displays, so a page that must name an account or offer a way out stays a
/// replaceable file.
/// </summary>
/// <remarks>
/// One encoder serves every page that shows an account. A value outside the bounds below is shown as nothing at all
/// rather than as something the page cannot vouch for, and the braces of whatever survives are escaped so a value can
/// never introduce another replacement token.
/// </remarks>
public static class DisplaySubstitution
{
    /// <summary>The longest value displayed.</summary>
    public const int MaximumLength = 2048;

    /// <summary>
    /// Determines whether an account may be shown at all.
    /// </summary>
    /// <param name="address">The captured address.</param>
    /// <returns><see langword="true"/> when it is within bounds and drawn from the allowed characters.</returns>
    public static bool IsUsableAddress(string? address) =>
        address is { Length: > 0 }
        && address.Length <= MaximumLength
        && string.Equals(address, address.Trim(), StringComparison.Ordinal)
        && Invites.InviteMiddleware.IsAnEmailAddress(address)
        && address.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '+' or '-' or '@');

    /// <summary>
    /// Encodes an account and its braces so it cannot introduce another replacement token.
    /// </summary>
    /// <param name="address">The captured address.</param>
    /// <returns>HTML-encoded text, or empty for an address that may not be shown.</returns>
    public static string Encode(string? address) => Escape(IsUsableAddress(address) ? address : string.Empty);

    /// <summary>
    /// Encodes the address AuthProxy built a page's action from.
    /// </summary>
    /// <param name="location">The address, which must navigate within this site.</param>
    /// <returns>HTML-encoded text, or empty for an address that could navigate off-site.</returns>
    /// <remarks>
    /// Only a same-site relative address is ever written into a page: a page's own way out must not be able to become
    /// somebody else's landing page. Everything the address is built from is already bounded, so this is the last check
    /// rather than the only one.
    /// </remarks>
    public static string EncodeLocalAction(string? location) =>
        Escape(location is { Length: > 0 } && location.Length <= MaximumLength && RelativeRedirect.IsSameSiteRelative(location) ? location : string.Empty);

    static string Escape(string? value) =>
        WebUtility.HtmlEncode(value ?? string.Empty)
            .Replace("{", "&#123;", StringComparison.Ordinal)
            .Replace("}", "&#125;", StringComparison.Ordinal);
}
