// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ErrorPages;

/// <summary>
/// The translation paths discovered at startup. No part of a request header becomes part of a path.
/// </summary>
internal sealed class PageTranslations
{
    readonly string? _configuredPath;
    readonly Dictionary<string, Dictionary<string, string>> _builtIn;
    readonly Dictionary<string, Dictionary<string, string>> _withOverrides;

    /// <summary>
    /// Initializes the translation catalog from the two page directories.
    /// </summary>
    /// <param name="configuredPath">The configured page directory, if any.</param>
    /// <param name="builtInPath">The built-in page directory.</param>
    public PageTranslations(string? configuredPath, string builtInPath)
    {
        _configuredPath = configuredPath;
        var builtIn = Discover(builtInPath);
        _builtIn = Index(builtIn);
        var overrides = Discover(configuredPath);
        _withOverrides = overrides.Length == 0 ? _builtIn : Index(overrides.Concat(builtIn));
    }

    /// <summary>
    /// Gets the known translation paths for a page.
    /// </summary>
    /// <param name="pageName">The name of the default page.</param>
    /// <param name="configuredPath">The currently configured page directory.</param>
    /// <returns>The available translations keyed by tag, or null.</returns>
    public Dictionary<string, string>? ForPage(string pageName, string? configuredPath)
    {
        // An options reload still affects ordinary page lookup, but does not admit new translations.
        var pages = string.Equals(configuredPath, _configuredPath, StringComparison.Ordinal) ? _withOverrides : _builtIn;
        return pages.GetValueOrDefault(pageName);
    }

    static string[] Discover(string? directory)
    {
        if (!Directory.Exists(directory))
        {
            return [];
        }

        try
        {
            return [.. Directory.EnumerateFiles(Path.GetFullPath(directory), "*.html").Order(StringComparer.Ordinal)];
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A missing or unreadable override directory must not prevent the built-in pages being served.
            return [];
        }
    }

    static Dictionary<string, Dictionary<string, string>> Index(IEnumerable<string> paths) => paths
        .Select(ReadTranslation)
        .OfType<Translation>()
        .GroupBy(translation => translation.PageName, StringComparer.Ordinal)
        .ToDictionary(
            page => page.Key,
            page => page.DistinctBy(translation => translation.Tag, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(translation => translation.Tag, translation => translation.Path, StringComparer.OrdinalIgnoreCase),
            StringComparer.Ordinal);

    static Translation? ReadTranslation(string path)
    {
        var stem = Path.GetFileNameWithoutExtension(path);
        var separator = stem.LastIndexOf('.');
        if (separator <= 0)
        {
            return null;
        }

        var tag = stem[(separator + 1)..];
        return LanguageTag.GetBase(tag) == tag ? new Translation(stem[..separator] + ".html", tag, path) : null;
    }

    sealed record Translation(string PageName, string Tag, string Path);
}
