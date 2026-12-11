// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.DataProtection;

namespace Cratis.AuthProxy.Rehearsals.given;

/// <summary>
/// Seals rehearsal cookies the way AuthProxy does, so a request can carry them and a response can be read back.
/// </summary>
public static class rehearsal_cookies
{
    static readonly EphemeralDataProtectionProvider _provider = new();

    /// <summary>
    /// Creates the cookie handler, bound to a configuration.
    /// </summary>
    /// <param name="config">The configuration.</param>
    /// <returns>The cookie handler.</returns>
    public static RehearsalCookies For(IOptionsMonitor<C.AuthProxy> config) => new(_provider, config);

    /// <summary>
    /// Makes the request carry a sealed rehearsal cookie for the signed-in account of the context.
    /// </summary>
    /// <param name="cookies">The cookie handler.</param>
    /// <param name="context">The request.</param>
    /// <param name="rehearsal">The rehearsal.</param>
    public static void SeedRehearsal(RehearsalCookies cookies, DefaultHttpContext context, string rehearsal)
    {
        var writer = new DefaultHttpContext { User = context.User, RequestServices = context.RequestServices };
        cookies.WriteRehearsal(writer, rehearsal).ShouldBeTrue();
        Append(context, Value(writer, Cookies.Rehearsal)!);
    }

    /// <summary>
    /// Makes the request carry sealed availability overrides for the signed-in account of the context.
    /// </summary>
    /// <param name="cookies">The cookie handler.</param>
    /// <param name="context">The request.</param>
    /// <param name="overrides">The overrides.</param>
    public static void SeedOverrides(RehearsalCookies cookies, DefaultHttpContext context, string overrides)
    {
        var writer = new DefaultHttpContext { User = context.User, RequestServices = context.RequestServices };
        cookies.WriteOverrides(writer, overrides).ShouldBeTrue();
        Append(context, Value(writer, Cookies.AvailabilityOverrides)!);
    }

    /// <summary>
    /// Gets the value a response set for a cookie, as <c language="text">name=value</c>, or <see langword="null"/>.
    /// </summary>
    /// <param name="context">The response.</param>
    /// <param name="name">The cookie name.</param>
    /// <returns>The cookie, or <see langword="null"/> when the response did not set it.</returns>
    public static string? Value(HttpContext context, string name)
    {
        var header = string.Join('\n', context.Response.Headers.SetCookie.ToArray());
        var start = header.IndexOf($"{name}=", StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var end = header.IndexOf(';', start);
        return header[start..end];
    }

    /// <summary>
    /// Checks whether a response removed a cookie.
    /// </summary>
    /// <param name="context">The response.</param>
    /// <param name="name">The cookie name.</param>
    /// <returns><see langword="true"/> when the response expired the cookie.</returns>
    public static bool Deleted(HttpContext context, string name) =>
        context.Response.Headers.SetCookie.Any(_ => _!.StartsWith($"{name}=;", StringComparison.Ordinal) && _.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Reads back, for the signed-in account, the rehearsal the response selected.
    /// </summary>
    /// <param name="cookies">The cookie handler.</param>
    /// <param name="context">The response.</param>
    /// <returns>The rehearsal, or <see langword="null"/>.</returns>
    public static string? ReadBackRehearsal(RehearsalCookies cookies, DefaultHttpContext context)
    {
        var reader = new DefaultHttpContext { User = context.User, RequestServices = context.RequestServices };
        reader.Request.Headers.Cookie = Value(context, Cookies.Rehearsal);
        return cookies.ReadRehearsal(reader, out _);
    }

    /// <summary>
    /// Reads back, for the signed-in account, the overrides the response set.
    /// </summary>
    /// <param name="cookies">The cookie handler.</param>
    /// <param name="context">The response.</param>
    /// <returns>The overrides, or <see langword="null"/>.</returns>
    public static string? ReadBackOverrides(RehearsalCookies cookies, DefaultHttpContext context)
    {
        var reader = new DefaultHttpContext { User = context.User, RequestServices = context.RequestServices };
        reader.Request.Headers.Cookie = Value(context, Cookies.AvailabilityOverrides);
        return cookies.ReadOverrides(reader, out _);
    }

    static void Append(DefaultHttpContext context, string cookie)
    {
        var existing = context.Request.Headers.Cookie.ToString();
        context.Request.Headers.Cookie = existing.Length == 0 ? cookie : $"{existing}; {cookie}";
    }
}
