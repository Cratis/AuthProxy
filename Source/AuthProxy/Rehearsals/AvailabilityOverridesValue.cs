// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The shape of the availability overrides text form, <c language="text">v1.&lt;manifestVersion&gt;.&lt;base64url bits&gt;</c>.
/// </summary>
/// <remarks>
/// AuthProxy checks only the shape and the size. Whether the manifest version is current, and whether each override
/// stays within the permission, is the application's decision, made against its own availability manifest.
/// </remarks>
public static partial class AvailabilityOverridesValue
{
    /// <summary>
    /// The longest bitset, in base64url characters, AuthProxy keeps — two bits per entry, so well over three thousand
    /// entries, and small enough to keep the sealed cookie far below the browser limit.
    /// </summary>
    public const int MaximumBitsetLength = 1024;

    [GeneratedRegex("\\Av1\\.[0-9a-f]{16}\\.[A-Za-z0-9_-]{0,1024}\\z", RegexOptions.CultureInvariant, 100)]
    private static partial Regex Pattern { get; }

    /// <summary>
    /// Checks whether a value has the v1 overrides shape.
    /// </summary>
    /// <param name="value">The candidate value.</param>
    /// <returns><see langword="true"/> when the value is well formed; otherwise <see langword="false"/>.</returns>
    public static bool IsWellFormed([NotNullWhen(true)] string? value) => value is not null && Pattern.IsMatch(value);
}
