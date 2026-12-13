// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.ComponentModel.DataAnnotations;

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the configuration for a regular OAuth 2.0 provider (non-OIDC) such as GitHub.
/// Unlike OIDC providers, OAuth providers require explicit endpoint URLs instead of an authority discovery document.
/// </summary>
public class OAuthProvider
{
    /// <summary>
    /// Gets or sets the display name shown on the login page (e.g. "GitHub").
    /// </summary>
    [Required]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the provider type / brand.  Used by the login UI to select the correct logo.
    /// Defaults to <see cref="OidcProviderType.Custom"/>.
    /// </summary>
    public OidcProviderType Type { get; set; } = OidcProviderType.Custom;

    /// <summary>
    /// Gets or sets the OAuth 2.0 authorization endpoint URL.
    /// </summary>
    [Required]
    public string AuthorizationEndpoint { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the OAuth 2.0 token endpoint URL.
    /// </summary>
    [Required]
    public string TokenEndpoint { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the URL of the user-information (profile) API endpoint.
    /// </summary>
    [Required]
    public string UserInformationEndpoint { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets an optional endpoint that returns the authenticated account's email addresses with explicit
    /// primary and verification flags.
    /// </summary>
    /// <remarks>
    /// This supports providers such as GitHub whose regular user-information endpoint can omit a private email and
    /// does not establish verification. The endpoint must return a JSON array with <c language="text">email</c>, <c language="text">verified</c>,
    /// and <c language="text">primary</c> properties. AuthProxy selects exactly one primary, verified address.
    /// </remarks>
    public string VerifiedEmailEndpoint { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the OAuth client ID registered with the provider.
    /// </summary>
    [Required]
    public string ClientId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the OAuth client secret.
    /// </summary>
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets extra OAuth scopes to request in addition to provider defaults.
    /// </summary>
    public IList<string> Scopes { get; set; } = [];

    /// <summary>
    /// Gets or sets the claim mappings from the user-info JSON response.
    /// Key is the claim type (e.g. <c language="text">ClaimTypes.Name</c> or a custom URN);
    /// value is the JSON field name in the user-info response (e.g. <c language="text">login</c>).
    /// </summary>
    public IDictionary<string, string> ClaimMappings { get; set; } = new Dictionary<string, string>();

    /// <summary>
    /// Gets or sets additional static parameters included in every authorization request to this provider.
    /// </summary>
    /// <remarks>
    /// Framework-owned OAuth parameters such as <c language="text">state</c>, <c language="text">redirect_uri</c>, and <c language="text">client_id</c> cannot be configured here.
    /// </remarks>
    public IDictionary<string, string> AuthorizationParameters { get; set; } = new Dictionary<string, string>();

    /// <summary>
    /// Gets or sets the optional canonical federated identity contract for this provider.
    /// OAuth providers must configure an explicit issuer because OAuth user-info does not establish one.
    /// When absent, the provider retains the legacy claim-selection and forwarding behavior.
    /// </summary>
    public CanonicalIdentity? CanonicalIdentity { get; set; }

    /// <summary>Gets or sets optional shorten-only browser-session settings. Null inherits the global session policy.</summary>
    public ProviderSession? Session { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether AuthProxy keeps the refresh token this provider issues at sign-in,
    /// server-side and encrypted, so a service allow-listed under <see cref="AuthProxy.ProviderTokenGrants"/> can obtain the
    /// signed-in person's access token. Defaults to <see langword="false"/>.
    /// </summary>
    /// <remarks>
    /// For GitHub the sign-in must use a GitHub App with expiring user tokens, because only those carry a refresh token.
    /// </remarks>
    public bool KeepTokens { get; set; }
}
