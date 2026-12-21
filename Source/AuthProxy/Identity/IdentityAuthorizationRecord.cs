// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Represents the versioned structured payload sealed into an identity authorization cookie.
/// </summary>
internal sealed record IdentityAuthorizationRecord
{
    /// <summary>
    /// Gets the current structured payload version.
    /// </summary>
    public const int CurrentVersion = 3;

    /// <summary>
    /// Gets the earlier payload version that is still accepted. It predates role authorities and carries no
    /// <see cref="RolesDigest"/>, which is what a deployment without role sources expects.
    /// </summary>
    public const int PreviousVersion = 2;

    /// <summary>
    /// Gets or initializes the payload version.
    /// </summary>
    public int Version { get; init; }

    /// <summary>
    /// Gets or initializes whether the record was issued after Required verification succeeded.
    /// Missing in older records, which must not bypass Required verification after an upgrade.
    /// </summary>
    public bool RequiredVerificationSucceeded { get; init; }

    /// <summary>
    /// Gets or initializes the Required services that actually verified the caller.
    /// Missing in older records, which cannot establish verification for the current services.
    /// </summary>
    public string[]? RequiredVerificationServices { get; init; }

    /// <summary>
    /// Gets or initializes the expiry as Unix time seconds.
    /// </summary>
    public long ExpiresAt { get; init; }

    /// <summary>
    /// Gets or initializes the tenant identifier.
    /// </summary>
    public string TenantId { get; init; } = string.Empty;

    /// <summary>
    /// Gets or initializes the validated account binding.
    /// </summary>
    public IdentityAccountBinding? Account { get; init; }

    /// <summary>
    /// Gets or initializes the digest of the roles the services' role sources added when the record was issued, or
    /// <see langword="null"/> when no service had a role source. Missing in version 2 records.
    /// </summary>
    public string? RolesDigest { get; init; }

    /// <summary>Gets or initializes the account's identity epoch when this record was issued.</summary>
    public string? Epoch { get; init; }
}
