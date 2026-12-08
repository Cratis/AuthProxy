// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Represents a configured bearer-token issuer with its defaults applied.
/// </summary>
/// <param name="Issuer">The exact issuer identifier a token and the issuer metadata must both name.</param>
/// <param name="MetadataAddress">The address of the issuer's metadata document.</param>
/// <param name="TokenTypes">The accepted JWT <c language="text">typ</c> header values.</param>
/// <param name="RequireHttps">Whether the metadata and JWKS documents must be retrieved over HTTPS.</param>
public sealed record ResolvedBearerIssuer(string Issuer, string MetadataAddress, IReadOnlyList<string> TokenTypes, bool RequireHttps)
{
    /// <summary>
    /// Gets whether to enforce the issuer's signing-key origin restriction rather than warn.
    /// </summary>
    public bool RestrictKeyOrigin { get; init; }

    /// <summary>
    /// Gets whether to enforce the issuer's stronger signing-key policy rather than warn.
    /// </summary>
    public bool RequireStrongKeys { get; init; }

    /// <summary>
    /// Gets the normalized extra origin the signing keys may be read from when the restriction is enforced,
    /// or <see langword="null"/> to permit only the metadata origin.
    /// </summary>
    public string? TrustedKeyOrigin { get; init; }

    /// <summary>
    /// Gets how the issuer is asked whether a validated token is still active, or <see langword="null"/> when it is not.
    /// </summary>
    public Configuration.BearerIssuerIntrospection? Introspection { get; init; }
}
