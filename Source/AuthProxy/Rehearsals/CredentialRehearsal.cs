// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The rehearsal a credential runs in, or why the credential is refused.
/// </summary>
/// <param name="Rehearsal">The rehearsal, or <see langword="null"/> for production.</param>
/// <param name="Refusal">The machine-readable reason the request is refused, or <see langword="null"/> when it is not.</param>
public sealed record CredentialRehearsal(string? Rehearsal, string? Refusal = null)
{
    /// <summary>Production.</summary>
    public static readonly CredentialRehearsal Production = new(Rehearsal: null);

    /// <summary>The token names more than one rehearsal.</summary>
    public static readonly CredentialRehearsal Ambiguous = new(Rehearsal: null, "rehearsal_ambiguous");

    /// <summary>The token names something that is not a rehearsal name.</summary>
    public static readonly CredentialRehearsal Invalid = new(Rehearsal: null, "rehearsal_invalid");

    /// <summary>The token names a rehearsal while the operator lock is closed.</summary>
    public static readonly CredentialRehearsal Disabled = new(Rehearsal: null, "rehearsal_disabled");

    /// <summary>
    /// Gets a value indicating whether the request is refused.
    /// </summary>
    public bool IsRefused => Refusal is not null;
}
