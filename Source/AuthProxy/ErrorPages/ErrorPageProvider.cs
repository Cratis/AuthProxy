// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.ErrorPages;

/// <summary>
/// Serves custom error pages from a configurable directory on disk.
/// </summary>
/// <remarks>
/// Page resolution order:
/// <list type="number">
///   <item>The directory configured in <see cref="C.AuthProxy.PagesPath"/> (when set and the directory exists).</item>
///   <item>A <c language="text">Pages</c> directory co-located with the application's content root.</item>
/// </list>
/// If neither location contains the requested page, a minimal inline HTML fallback is written.
/// </remarks>
/// <param name="environment">The web host environment, used to locate the application content root.</param>
/// <param name="config">The auth proxy configuration monitor.</param>
public class ErrorPageProvider(IWebHostEnvironment environment, IOptionsMonitor<C.AuthProxy> config) : IErrorPageProvider
{
    readonly PageTranslations _translations = new(config.CurrentValue.PagesPath, Path.Combine(environment.ContentRootPath ?? string.Empty, "Pages"));

    /// <inheritdoc/>
    public async Task WriteErrorPageAsync(HttpContext context, string pageName, int statusCode, IReadOnlyDictionary<string, string>? substitutions = null)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "text/html; charset=utf-8";

        var configuredPath = config.CurrentValue.PagesPath;
        var (translatedPath, language) = Negotiate(context, pageName, configuredPath);
        var pagePath = translatedPath ?? ResolvePage(pageName, configuredPath);
        if (pagePath is not null)
        {
            var html = await File.ReadAllTextAsync(pagePath);
            foreach (var (token, value) in substitutions ?? new Dictionary<string, string>())
            {
                html = html.Replace(token, value, StringComparison.Ordinal);
            }

            if (language is not null)
            {
                context.Response.Headers.ContentLanguage = language;
                html = PageHtmlLanguage.Set(html, language);
            }

            await context.Response.WriteAsync(InjectBaseHref(html, WellKnownPaths.Pages + "/"));
            return;
        }

        await context.Response.WriteAsync(
            "<!DOCTYPE html>" +
            "<html lang=\"en\">" +
            "<head><meta charset=\"utf-8\"><title>Error " + statusCode + "</title></head>" +
            "<body><h1>Error " + statusCode + "</h1></body>" +
            "</html>");
    }

    static string InjectBaseHref(string html, string baseHref)
    {
        if (html.Contains("<base ", StringComparison.OrdinalIgnoreCase))
        {
            return html;
        }

        var tag = $"<base href=\"{baseHref}\">";
        var headStart = html.IndexOf("<head", StringComparison.OrdinalIgnoreCase);
        if (headStart >= 0)
        {
            var headTagEnd = html.IndexOf('>', headStart);
            if (headTagEnd >= 0)
            {
                return html.Insert(headTagEnd + 1, tag);
            }
        }

        return tag + html;
    }

    (string? Path, string? Language) Negotiate(HttpContext context, string pageName, string? configuredPath)
    {
        if (_translations.ForPage(pageName, configuredPath) is not { } translations)
        {
            return default;
        }

        // A cache must also vary the default response when another request could receive a translation.
        context.Response.Headers.AppendCommaSeparatedValues(HeaderNames.Vary, HeaderNames.AcceptLanguage);
        var language = AcceptLanguage.Negotiate(context.Request.Headers.AcceptLanguage, translations.Keys);
        return language is not null && translations.TryGetValue(language, out var path) && File.Exists(path)
            ? (path, language)
            : default;
    }

    string? ResolvePage(string pageName, string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            var configuredPage = Path.Combine(configuredPath, pageName);
            if (File.Exists(configuredPage))
            {
                return configuredPage;
            }
        }

        var defaultPage = Path.Combine(environment.ContentRootPath, "Pages", pageName);
        if (File.Exists(defaultPage))
        {
            return defaultPage;
        }

        return null;
    }
}
