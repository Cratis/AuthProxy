// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy;

/// <summary>
/// Tells a request a page of this origin made from one another site made, for the state-changing endpoints AuthProxy
/// serves itself.
/// </summary>
/// <remarks>
/// A browser names the site a request came from in <c language="text">Sec-Fetch-Site</c> and, for a cross-origin or
/// state-changing request, its origin in <c language="text">Origin</c>. Either naming another site is enough to refuse.
/// </remarks>
static class CrossOriginRequests
{
    const string SecFetchSite = "Sec-Fetch-Site";

    /// <summary>
    /// Checks whether a request came from another site or origin.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <returns><see langword="true"/> when the browser said the request is cross-site or cross-origin.</returns>
    internal static bool IsCrossOrigin(HttpRequest request)
    {
        var site = request.Headers[SecFetchSite].ToString();
        if (IsForeignSite(site))
        {
            return true;
        }

        var origin = request.Headers.Origin.ToString();
        return origin.Length > 0 && !IsOwnOrigin(request, origin);
    }

    /// <summary>
    /// Checks whether the browser positively said the request came from this origin.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <returns><see langword="true"/> when the request is known to be same-origin.</returns>
    internal static bool IsSameOrigin(HttpRequest request) =>
        string.Equals(request.Headers[SecFetchSite].ToString(), "same-origin", StringComparison.OrdinalIgnoreCase)
        || (request.Headers.Origin.ToString() is { Length: > 0 } origin && IsOwnOrigin(request, origin));

    static bool IsForeignSite(string site) =>
        site.Length > 0
        && !string.Equals(site, "same-origin", StringComparison.OrdinalIgnoreCase)
        && !string.Equals(site, "none", StringComparison.OrdinalIgnoreCase);

    static bool IsOwnOrigin(HttpRequest request, string origin) =>
        string.Equals(origin, $"{request.Scheme}://{request.Host.Value}", StringComparison.OrdinalIgnoreCase);
}
