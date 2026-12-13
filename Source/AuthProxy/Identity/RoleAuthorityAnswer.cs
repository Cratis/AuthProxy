// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Represents what a service's role authorities answered together.
/// </summary>
/// <param name="Roles">The roles the authorities contributed, distinct and in the order they were named.</param>
/// <param name="VerifiedRequired">The labels of the Required authorities that admitted the caller.</param>
/// <param name="RefusedBy">The label of the authority that refused the caller, or <see langword="null"/> when none did.</param>
/// <param name="Reason">The bounded reason the refusing authority's answer was not a positive.</param>
public sealed record RoleAuthorityAnswer(
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> VerifiedRequired,
    string? RefusedBy,
    IdentityVerificationReason Reason)
{
    /// <summary>
    /// Gets a value indicating whether an authority refused the caller.
    /// </summary>
    public bool IsRefused => RefusedBy is not null;

    /// <summary>
    /// Creates the answer of authorities that admitted the caller.
    /// </summary>
    /// <param name="roles">The contributed roles.</param>
    /// <param name="verifiedRequired">The Required authorities that admitted.</param>
    /// <returns>The answer.</returns>
    public static RoleAuthorityAnswer Admitted(IReadOnlyList<string> roles, IReadOnlyList<string> verifiedRequired) =>
        new(roles, verifiedRequired, null, IdentityVerificationReason.Verified);

    /// <summary>
    /// Creates the answer of a Required authority that did not admit the caller.
    /// </summary>
    /// <param name="refusedBy">The label of the authority.</param>
    /// <param name="reason">Why its answer was not a positive.</param>
    /// <returns>The answer.</returns>
    public static RoleAuthorityAnswer Refused(string refusedBy, IdentityVerificationReason reason) =>
        new([], [], refusedBy, reason);
}
