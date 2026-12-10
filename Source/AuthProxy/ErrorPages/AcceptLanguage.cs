// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Primitives;

namespace Cratis.AuthProxy.ErrorPages;

/// <summary>
/// Negotiates static page languages using the matching rules from Arc 25.24.0 (where the matcher is internal).
/// </summary>
/// <param name="ranges">The validated preferences, ordered by quality and then header order.</param>
internal sealed partial class AcceptLanguage(AcceptLanguage.Preference[] ranges)
{
    const int MaximumLength = 8 * 1024;
    const int MaximumEntries = 32;

    [GeneratedRegex(@"\A[qQ]=(0(\.[0-9]{0,3})?|1(\.0{0,3})?)\z", RegexOptions.ExplicitCapture | RegexOptions.NonBacktracking)]
    private static partial Regex QualityParameter { get; }

    /// <summary>
    /// Parses the header and selects a known translation, or returns null to serve the default page.
    /// </summary>
    /// <param name="header">The Accept-Language field values.</param>
    /// <param name="supported">The discovered translation tags in preference order.</param>
    /// <returns>The chosen tag from <paramref name="supported"/>, or null.</returns>
    internal static string? Negotiate(StringValues header, IEnumerable<string> supported) => Read(header)?.Match(supported);

    static AcceptLanguage? Read(StringValues values)
    {
        if (values.Count is 0 or > MaximumEntries || !FitsLengthLimit(values))
        {
            return null;
        }

        var header = values.ToString().AsSpan();
        Span<Range> items = stackalloc Range[MaximumEntries + 1];
        var count = header.Split(items, ',');
        if (count > MaximumEntries)
        {
            return null;
        }

        var entries = new Dictionary<string, Preference>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < count; index++)
        {
            // Unlike Arc, reject the whole header on malformed input at this unauthenticated boundary.
            if (ReadEntry(header[items[index]], index) is not { } entry)
            {
                return null;
            }

            KeepBestOccurrence(entries, entry);
        }

        return new([.. entries.Values.OrderByDescending(range => range.Quality).ThenBy(range => range.Index)]);
    }

    static bool FitsLengthLimit(StringValues values)
    {
        // Bound the combined length before allocating a string for multiple field values.
        var remaining = MaximumLength - (values.Count - 1);
        foreach (var value in values)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            remaining -= value.Length;
            if (remaining < 0)
            {
                return false;
            }
        }

        return true;
    }

    static void KeepBestOccurrence(Dictionary<string, Preference> entries, Preference entry)
    {
        if (!entries.TryGetValue(entry.Tag, out var previous) || entry.Quality > previous.Quality)
        {
            entries[entry.Tag] = entry;
        }
    }

    static Preference? ReadEntry(ReadOnlySpan<char> item, int index)
    {
        var separator = item.IndexOf(';');
        var language = (separator < 0 ? item : item[..separator]).Trim(" \t").ToString();
        var quality = separator < 0 ? 1000 : ReadQuality(item[(separator + 1)..].Trim(" \t"));
        var tag = language == "*" ? language : LanguageTag.GetBase(language);
        return quality >= 0 && tag is not null ? new Preference(tag, Alias(tag), quality, index) : null;
    }

    static int ReadQuality(ReadOnlySpan<char> parameter) => QualityParameter.IsMatch(parameter)
        ? (int)(decimal.Parse(parameter[2..], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture) * 1000)
        : -1;

    static string Alias(string tag)
    {
        var separator = tag.IndexOf('-');
        var language = separator < 0 ? tag : tag[..separator];
        return language.Equals("no", StringComparison.OrdinalIgnoreCase) ? "nb" + tag[language.Length..] : tag;
    }

    static int Specificity(string range, string supported) => range switch
    {
        "*" => 0,
        _ when supported.Equals(range, StringComparison.OrdinalIgnoreCase) => range.Length,
        _ when supported.Length > range.Length && supported[range.Length] == '-' && supported.StartsWith(range, StringComparison.OrdinalIgnoreCase) => range.Length,
        _ => -1
    };

    static int PreferenceRank(Preference range, string tag)
    {
        var written = Specificity(range.Tag, tag);
        var aliased = Specificity(range.Alias, tag);

        // At equal prefix length, matching the written range is more specific than matching its alias.
        return written >= aliased ? (written * 2) + 1 : aliased * 2;
    }

    string? Match(IEnumerable<string> supported)
    {
        foreach (var range in ranges)
        {
            if (range.Quality == 0)
            {
                break;
            }

            if (range.Tag == "*")
            {
                // A wildcard prefers the normal page unless English was excluded.
                return IsEligible("en") ? null : supported.FirstOrDefault(IsEligible);
            }

            if (MatchRange(range, supported) is { } match)
            {
                return match;
            }
        }

        return null;
    }

    string? MatchRange(Preference range, IEnumerable<string> supported) =>
        Exact(range.Tag, supported) ?? Exact(range.Alias, supported) ?? MatchParent(range.Alias, supported) ?? MatchDescendant(range.Alias, supported);

    string? Exact(string value, IEnumerable<string> supported) =>
        supported.FirstOrDefault(tag => tag.Equals(value, StringComparison.OrdinalIgnoreCase) && IsEligible(tag));

    string? MatchParent(string candidate, IEnumerable<string> supported)
    {
        while (candidate.LastIndexOf('-') is var separator && separator >= 0)
        {
            candidate = candidate[..separator];
            if (Exact(candidate, supported) is { } match)
            {
                return match;
            }
        }

        return null;
    }

    string? MatchDescendant(string candidate, IEnumerable<string> supported)
    {
        var prefix = candidate + "-";
        return supported.Where(tag => tag.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && IsEligible(tag)).Take(2).ToArray() is [var descendant]
            ? descendant
            : null;
    }

    bool IsEligible(string tag)
    {
        var positive = -1;
        var excluded = -1;
        foreach (var range in ranges)
        {
            var specificity = PreferenceRank(range, tag);
            if (range.Quality == 0)
            {
                excluded = Math.Max(excluded, specificity);
            }
            else
            {
                positive = Math.Max(positive, specificity);
            }
        }

        return excluded < 0 || positive > excluded;
    }

    /// <summary>
    /// A header preference and its original position.
    /// </summary>
    /// <param name="Tag">The validated base range.</param>
    /// <param name="Alias">The explicit alias of the range, if any.</param>
    /// <param name="Quality">The weight in thousandths.</param>
    /// <param name="Index">The original header index.</param>
    internal readonly record struct Preference(string Tag, string Alias, int Quality, int Index);
}
