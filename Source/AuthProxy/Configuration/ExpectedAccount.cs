// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Configures the opt-in expected-account check of a sign-in hand-off.
/// </summary>
/// <remarks>
/// When another application hands a signed-in person over to a host behind AuthProxy, the provider still holds the
/// session from moments ago, so the round trip completes without interaction — and a browser holding several accounts
/// at that provider returns whichever one is its current default. Configure this section and the hand-off may name
/// the account it expects, in a short-lived signed envelope presented as <c language="text">expected_account</c> on
/// <c language="text">/.cratis/login/{scheme}</c>. A callback that returns a different subject establishes no session.
/// <para>
/// Leave the section unset — the default — and no envelope is accepted and nothing is checked. The per-request
/// <c language="text">login_hint</c> works without it; it only steers the provider and is never trusted for identity.
/// </para>
/// </remarks>
public class ExpectedAccount
{
    /// <summary>
    /// Gets or sets a value indicating whether the envelope is verified with the invitation issuer's trust —
    /// <see cref="Invite.PublicKeyPem"/>, or <see cref="Invite.TokenMetadataUrl"/> with its published keys.
    /// </summary>
    /// <remarks>
    /// The hand-off and the invitation come from the same party in every deployment this exists for, so this avoids
    /// configuring one key twice. The two token kinds are told apart by the envelope's required
    /// <c language="text">purpose</c> claim, not by audience: the invitation metadata document binds both the issuer and
    /// the audience, so an envelope verified through it necessarily names the same audience as an invitation token.
    /// </remarks>
    public bool TrustInvitationIssuer { get; set; }

    /// <summary>
    /// Gets or sets the RSA public key PEM that verifies the envelope's signature, for a deployment whose hand-off is
    /// signed by somebody other than the invitation issuer. Leave empty when <see cref="TrustInvitationIssuer"/> is set.
    /// </summary>
    public string PublicKeyPem { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the expected envelope issuer (<c language="text">iss</c> claim). Required with
    /// <see cref="PublicKeyPem"/>; inherited from <see cref="Invite.Issuer"/> when left empty with
    /// <see cref="TrustInvitationIssuer"/>.
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the expected envelope audience (<c language="text">aud</c> claim). Required with
    /// <see cref="PublicKeyPem"/>; inherited from <see cref="Invite.Audience"/> when left empty with
    /// <see cref="TrustInvitationIssuer"/>.
    /// </summary>
    public string Audience { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the longest lifetime an envelope may claim, measured as <c language="text">exp</c> minus
    /// <c language="text">iat</c>. The default is five minutes, and the accepted range is thirty seconds to fifteen minutes.
    /// </summary>
    /// <remarks>
    /// A bounded lifetime is the whole replay control. An envelope only ever <em>constrains</em> a sign-in — replaying
    /// one grants nothing, it merely insists on the same account again — so there is no replay store to keep.
    /// </remarks>
    public TimeSpan MaxLifetime { get; set; } = TimeSpan.FromMinutes(5);
}
