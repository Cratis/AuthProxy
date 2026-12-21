// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.ForwardedIdentity;

/// <summary>The signing decision from route selection, carried to the final outbound message.</summary>
/// <param name="settings">The selected service's signing settings, or null for an unsigned service.</param>
/// <param name="rehearsal">The selected rehearsal that must arrive under a covering proof, if any.</param>
internal sealed class ForwardedIdentitySigningSnapshot(C.ForwardedIdentitySigning? settings, string? rehearsal)
{
    /// <summary>Gets the typed outbound-request snapshot marker.</summary>
    internal static readonly HttpRequestOptionsKey<ForwardedIdentitySigningSnapshot> OptionsKey = new("Cratis.AuthProxy.ForwardedIdentity.SigningSnapshot");

    /// <summary>Gets the selected service's signing settings.</summary>
    internal C.ForwardedIdentitySigning? Settings { get; } = settings;

    /// <summary>Gets the selected rehearsal, if any.</summary>
    internal string? Rehearsal { get; } = rehearsal;
}
