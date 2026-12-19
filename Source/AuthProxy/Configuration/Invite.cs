// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the configuration for the invite system.
/// </summary>
public class Invite
{
    /// <summary>
    /// Gets or sets the absolute URL of the lobby's invitation-token issuer metadata,
    /// e.g. <c language="text">https://lobby.example.com/.well-known/ante/invitation-token</c>.
    /// When set, Issuer and Audience are required and PublicKeyPem must be empty.
    /// </summary>
    public string TokenMetadataUrl { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the RSA public key PEM used to verify invite token signatures.
    /// </summary>
    public string PublicKeyPem { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the expected token issuer (<c language="text">iss</c> claim).
    /// Required when TokenMetadataUrl is set; otherwise leave empty to skip issuer validation.
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the expected token audience (<c language="text">aud</c> claim).
    /// Required when TokenMetadataUrl is set; otherwise leave empty to skip audience validation.
    /// </summary>
    public string Audience { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the absolute URL of the invitation authority's completion endpoint,
    /// e.g. <c language="text">https://lobby.example.com/_invite/exchange</c>.
    /// </summary>
    public string ExchangeUrl { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the absolute URL of the same invitation authority's staging endpoint.
    /// </summary>
    /// <remarks>
    /// AuthProxy calls this endpoint before starting provider authentication. The call binds the exact invitation
    /// capability to a new transaction and challenge under a signed stage attestation.
    /// </remarks>
    public string StageUrl { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the signed invitation-attestation configuration.
    /// </summary>
    /// <remarks>
    /// Configure this together with <see cref="StageUrl"/> to enable the two-stage, positively authenticated
    /// invitation protocol. Without it, AuthProxy retains the released legacy exchange for compatibility; do not
    /// use that legacy mode as an authority for creating or linking an account.
    /// </remarks>
    public InvitationAttestation? Attestation { get; set; }

    /// <summary>
    /// Gets or sets the URL to redirect to when the authenticated user's subject is already
    /// associated with an existing user during the invite exchange (Phase 2).
    /// When set, the user is redirected to this URL instead of the built-in
    /// <c language="text">invitation-subject-already-exists.html</c> page.
    /// Leave empty to serve the built-in well-known error page.
    /// </summary>
    public string SubjectAlreadyExistsUrl { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the claim name in the invite token that holds the tenant ID.
    /// When set, AuthProxy compares this claim with the tenant resolved for the request.
    /// <see cref="MatchingTenantInvitationDestination"/> controls the destination when they match.
    /// Leave empty when invitation routing does not observe a tenant relation.
    /// </summary>
    public string TenantClaim { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets where the browser is redirected after a successfully completed invitation whose
    /// <see cref="TenantClaim"/> value matches the resolved tenant.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Defaults to <see cref="InvitationCompletionDestination.ReturnUrl"/> to preserve the released behavior
    /// and let the browser continue toward the invitation challenge's return URL. Set to
    /// <see cref="InvitationCompletionDestination.Lobby"/> to redirect matching-tenant invitations to
    /// <see cref="Lobby"/> like other successfully completed invitations.
    /// </para>
    /// <para>
    /// This setting changes only the post-completion redirect choice. It does not change invitation staging,
    /// completion, tenant matching, recipient binding, attestations, transactions, cookies, or sessions.
    /// </para>
    /// <para>
    /// Matching-tenant invitations are those where the configured <see cref="TenantClaim"/> value in the
    /// invitation capability equals the tenant resolved for the request. The equality does not prove that
    /// the invitation was issued by that tenant — any issuer holding the signing key can write that claim.
    /// It proves only that the invitation names the tenant the request is being served for, which is enough
    /// to know whether the browser should stay in the tenant's own surface or continue through Lobby.
    /// </para>
    /// </remarks>
    public InvitationCompletionDestination MatchingTenantInvitationDestination { get; set; } = InvitationCompletionDestination.ReturnUrl;

    /// <summary>
    /// Gets or sets the claim name in the invite token that holds the email address for which the invitation
    /// was issued. An empty value disables AuthProxy's email-binding enforcement. When configured and present
    /// in a validated invite token and <see cref="RequireVerifiedEmail"/> is enabled, AuthProxy compares it
    /// with provider-supplied email evidence from the authenticated session before the Phase-2 exchange.
    /// The provider-supplied address and its reported verification status are forwarded to the exchange
    /// endpoint regardless of this setting. The signed protocol still requires the claim, because it names
    /// the invited recipient to the invitation authority.
    /// </summary>
    /// <remarks>
    /// AuthProxy reads the address from <c language="text">email</c>, then <c language="text">ClaimTypes.Email</c>, and finally
    /// <c language="text">preferred_username</c> only when that value has an email-address shape. If no address is available,
    /// AuthProxy rejects the invite with <c language="text">invitation-email-unavailable.html</c>. If the address differs from
    /// the invited address, or the provider explicitly supplies <c language="text">email_verified=false</c>, AuthProxy rejects
    /// it with <c language="text">invitation-email-mismatch.html</c>.
    /// <para>
    /// The <c language="text">email_verified</c> claim is provider-supplied evidence, not a universal AuthProxy attestation.
    /// An explicit <see langword="false"/> is rejected; a missing or unparsable value is forwarded as
    /// <see langword="null"/> and does not independently prove ownership. OAuth provider registrations do not
    /// currently map <c language="text">email_verified</c>, so their address is accepted as provider-supplied session evidence
    /// with a <see langword="null"/> verification status. For example, GitHub's <c language="text">/user</c> response can omit
    /// a private email address, and AuthProxy does not make a separate <c language="text">/user/emails</c> request.
    /// </para>
    /// </remarks>
    public string EmailClaim { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the claim name in the invite token that carries an optional same-site relative landing path.
    /// When set and the token holds a safe path, a successfully completed invitation that would continue toward the
    /// return URL lands there instead. The Lobby always takes precedence. Leave empty to disable the feature.
    /// The conventional value is <c language="text">landing_destination</c>.
    /// </summary>
    public string LandingDestinationClaim { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether the account that accepts an invitation must prove ownership of the
    /// invited address. Defaults to <see langword="false"/>.
    /// </summary>
    /// <remarks>
    /// By default the invitation capability is the only recipient authority: whoever holds the link may accept it,
    /// with any account they sign in with, and only until the invitation has been used, revoked or has expired.
    /// The invited address and the account's address are independent. When enabled, the provider must supply
    /// exactly one well-formed address that is explicitly verified and equals the invited address (compared
    /// case-insensitively), otherwise the invitation is refused with <c language="text">invitation-email-mismatch.html</c>
    /// or <c language="text">invitation-email-unavailable.html</c>, and the signed attestation carries the verified
    /// address for the invitation authority to compare. Enabling it also requires <see cref="EmailClaim"/>.
    /// </remarks>
    public bool RequireVerifiedEmail { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the invitation ID from the invite token (<c language="text">jti</c>)
    /// should be appended to the lobby redirect URL query string after a successful invite exchange.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool AppendInvitationIdToQueryString { get; set; }

    /// <summary>
    /// Gets or sets the query-string key used when <see cref="AppendInvitationIdToQueryString"/> is enabled.
    /// Defaults to <c language="text">invitationId</c>.
    /// </summary>
    public string InvitationIdQueryStringKey { get; set; } = "invitationId";

    /// <summary>
    /// Gets or sets a value indicating whether unresolved-tenant requests should redirect to the lobby frontend.
    /// Defaults to <see langword="false"/> so unresolved tenants stay in the current proxy and receive
    /// the proxy's local response behavior.
    /// </summary>
    public bool RedirectToLobbyWhenTenantUnresolved { get; set; }

    /// <summary>
    /// Gets or sets claim mappings to forward values from the invite token into
    /// the principal sent to the identity details provider.
    /// This allows invite claims and identity-provider claims to be combined in a configurable way.
    /// </summary>
    public IList<InviteClaimForwarding> ClaimsToForward { get; set; } = [];

    /// <summary>
    /// Gets or sets the lobby service configuration.
    /// When set, requests from users without a resolved tenant are forwarded to this service's frontend,
    /// invite exchanges return here, and registrations can redirect to its configured registration endpoint.
    /// This configuration does not create proxy clusters. Setting ActivityTimeout on the lobby or any of its
    /// endpoints fails configuration validation; configure the proxied service under AuthProxy.Services instead.
    /// </summary>
    public Service? Lobby { get; set; }
}
