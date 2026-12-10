// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.RegularExpressions;

namespace Cratis.AuthProxy.ErrorPages;

/// <summary>
/// Applies the selected translation tag to the document root of a page template.
/// </summary>
internal static partial class PageHtmlLanguage
{
    [GeneratedRegex("""\A(?:\s|<!--[\s\S]*?-->|<!doctype\s+[^>]*>)*(?<root><html(?:\s+(?:[^"'<>]|"[^"]*"|'[^']*')*)?/?>)?""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture | RegexOptions.NonBacktracking)]
    private static partial Regex DocumentStart { get; }

    [GeneratedRegex("""\s+(?<name>[^\s"'<>/=]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?""", RegexOptions.ExplicitCapture | RegexOptions.NonBacktracking)]
    private static partial Regex Attribute { get; }

    /// <summary>
    /// Updates or inserts the root language attribute, leaving the rest of the document unchanged.
    /// </summary>
    /// <param name="html">The trusted page template.</param>
    /// <param name="tag">The validated tag of the selected translation.</param>
    /// <returns>The page with its language declared.</returns>
    internal static string Set(string html, string tag)
    {
        var start = DocumentStart.Match(html);
        var root = start.Groups["root"];
        var language = $"lang=\"{tag}\"";
        if (!root.Success)
        {
            return html.Insert(start.Length, $"<html {language}>");
        }

        foreach (Match match in Attribute.Matches(root.Value))
        {
            var name = match.Groups["name"];
            if (name.ValueSpan.Equals("lang", StringComparison.OrdinalIgnoreCase))
            {
                var index = root.Index + name.Index;
                return string.Concat(html.AsSpan(0, index), language, html.AsSpan(root.Index + match.Index + match.Length));
            }
        }

        return html.Insert(root.Index + "<html".Length, $" {language}");
    }
}
