// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.given;

/// <summary>
/// The signed v1 deployment with rehearsal selection open, confirmed by the signed application service.
/// </summary>
public class RehearsalSelectionHarness : ForwardedIdentityHarness
{
    /// <summary>
    /// Builds a cookie-session request for one user, carrying the cookies a previous response set.
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="path">The path and query.</param>
    /// <param name="user">The signed-in user.</param>
    /// <param name="cookies">The cookies to carry, as <c language="text">name=value</c> pairs.</param>
    /// <returns>The request.</returns>
    public static HttpRequestMessage Session(HttpMethod method, string path, string user, params string[] cookies)
    {
        var request = SecurityHarness.Authenticated(method, path, user);
        request.Headers.Host = SignedHost;
        request.Headers.Add(UpstreamRequestsHarness.SessionHeader, "session");
        if (cookies.Length > 0)
        {
            request.Headers.Add("Cookie", string.Join("; ", cookies));
        }

        return request;
    }

    /// <summary>
    /// Reads a cookie a response set, as <c language="text">name=value</c>.
    /// </summary>
    /// <param name="response">The response.</param>
    /// <param name="name">The cookie name.</param>
    /// <returns>The cookie, or <see langword="null"/>.</returns>
    public static string? Cookie(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.Select(value => value.Split(';')[0]).FirstOrDefault(pair => pair.StartsWith($"{name}=", StringComparison.Ordinal) && pair.Length > name.Length + 1)
            : null;

    /// <inheritdoc/>
    protected override void AddSettings(IDictionary<string, string?> settings)
    {
        base.AddSettings(settings);
        settings[$"{C.AuthProxy.SectionKey}:Rehearsals:Selection:Enabled"] = "true";
        settings[$"{C.AuthProxy.SectionKey}:Rehearsals:Selection:Service"] = "app";
    }
}
