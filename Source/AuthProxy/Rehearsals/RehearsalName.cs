// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The rules a rehearsal name follows: a letter, then up to 31 letters, digits or hyphens, and never
/// <c language="text">Production</c> or <c language="text">Main</c> in any case. The absence of a name means production.
/// </summary>
public static partial class RehearsalName
{
    static readonly string[] _reserved = ["Production", "Main"];

    [GeneratedRegex("\\A[A-Za-z][A-Za-z0-9-]{0,31}\\z", RegexOptions.CultureInvariant, 100)]
    private static partial Regex Pattern { get; }

    /// <summary>
    /// Checks whether a value is a usable rehearsal name.
    /// </summary>
    /// <param name="name">The candidate name.</param>
    /// <returns><see langword="true"/> when the value names a rehearsal; otherwise <see langword="false"/>.</returns>
    public static bool IsValid([NotNullWhen(true)] string? name) =>
        name is not null
        && Pattern.IsMatch(name)
        && !_reserved.Contains(name, StringComparer.OrdinalIgnoreCase);
}
