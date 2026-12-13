// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The reasons a rehearsal selection or an availability override is refused, in the wire form answered as
/// <c language="text">{ "refusal": "..." }</c>.
/// </summary>
/// <remarks>
/// The application decides most refusals and AuthProxy passes them through, so the caller can tell whom to ask:
/// <see cref="NotAvailable"/> (the operator) from <see cref="Forbidden"/> (the application owner). AuthProxy adds
/// <see cref="OperatorLockClosed"/> for its own lock and <see cref="OverridesNotAllowed"/> when the confirmed override
/// permission is <c language="text">none</c>.
/// </remarks>
public static partial class RehearsalRefusals
{
    /// <summary>The rehearsal is not available to the caller; the operator can grant it.</summary>
    public const string NotAvailable = "not-available";

    /// <summary>The caller is not permitted to select the rehearsal; the application owner decides.</summary>
    public const string Forbidden = "forbidden";

    /// <summary>The application does not allow rehearsal switching.</summary>
    public const string SwitchingNotAllowed = "switching-not-allowed";

    /// <summary>The application does not declare the rehearsal.</summary>
    public const string Undeclared = "undeclared";

    /// <summary>The application did not accept the forwarded identity proof as covering the rehearsal.</summary>
    public const string NotProven = "not-proven";

    /// <summary>The AuthProxy operator lock for rehearsal selection is closed.</summary>
    public const string OperatorLockClosed = "operator-lock-closed";

    /// <summary>The caller may not override availability where it runs.</summary>
    public const string OverridesNotAllowed = "not-allowed";

    [GeneratedRegex("\\A[a-z][a-z0-9-]{0,63}\\z", RegexOptions.CultureInvariant, 100)]
    private static partial Regex Pattern { get; }

    /// <summary>
    /// Reads the application's refusal from its wire form.
    /// </summary>
    /// <remarks>
    /// A refusal the application adds later passes through unchanged as long as it has the shape of one: a lowercase
    /// letter followed by up to 63 lowercase letters, digits or hyphens. Anything else, including no refusal at all, is
    /// <see cref="Forbidden"/>, so the caller is never told something the application did not say.
    /// </remarks>
    /// <param name="value">The wire value, or <see langword="null"/> when the application gave none.</param>
    /// <returns>The refusal to pass on.</returns>
    public static string FromWireValue(string? value) => IsWellFormed(value) ? value : Forbidden;

    static bool IsWellFormed([NotNullWhen(true)] string? value) => value is not null && Pattern.IsMatch(value);
}
