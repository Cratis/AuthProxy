// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// What AuthProxy forwards about rehearsals for one request, after it was confirmed or derived from a credential.
/// </summary>
/// <param name="Rehearsal">The rehearsal, or <see langword="null"/> for production.</param>
/// <param name="Overrides">The availability overrides, or <see langword="null"/> for none.</param>
/// <param name="Permission">The override permission the application confirmed.</param>
public sealed record ForwardedRehearsal(string? Rehearsal, string? Overrides, OverridePermission Permission)
{
    /// <summary>
    /// Production, without overrides: nothing is forwarded.
    /// </summary>
    public static readonly ForwardedRehearsal Production = new(null, null, OverridePermission.None);

    /// <summary>
    /// Gets a value indicating whether anything is forwarded at all.
    /// </summary>
    public bool IsEmpty => Rehearsal is null && ForwardedOverrides is null;

    /// <summary>
    /// Gets the overrides that may be forwarded: only with a permission that allows any.
    /// </summary>
    public string? ForwardedOverrides => Permission == OverridePermission.None ? null : Overrides;
}
