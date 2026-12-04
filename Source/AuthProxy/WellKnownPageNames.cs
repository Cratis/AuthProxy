// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy;

/// <summary>
/// Holds the well-known file names for the custom error pages served by the ingress.
/// </summary>
public static class WellKnownPageNames
{
    /// <summary>
    /// The page returned when a requested resource is not found (HTTP 404).
    /// </summary>
    public const string NotFound = "404.html";

    /// <summary>
    /// The page returned when the caller is not authorized to access a resource (HTTP 403).
    /// </summary>
    public const string Forbidden = "403.html";

    /// <summary>
    /// The page returned when an authenticated caller does not satisfy the claim requirements declared in
    /// <c language="text">Cratis:AuthProxy:Authorization</c> — signed in, but not someone this deployment lets in.
    /// </summary>
    /// <remarks>
    /// Distinct from <see cref="Forbidden"/>, which answers the application refusing a caller it does
    /// recognize. This one is the proxy refusing before the application is ever reached, and it is the only
    /// refusal whose remedy is to come back as somebody else — so the page has to offer signing out, or the
    /// person is stuck on it.
    /// </remarks>
    public const string NotAuthorized = "not-authorized.html";

    /// <summary>
    /// The page returned when the resolved tenant does not exist in the system.
    /// </summary>
    public const string TenantNotFound = "tenant-not-found.html";

    /// <summary>
    /// The page returned when an authenticated user is not associated with any organization,
    /// so no tenant can be resolved for the request.
    /// </summary>
    public const string NoOrganization = "no-organization.html";

    /// <summary>
    /// The page returned when the tenant selection endpoint cannot be reached or does not give
    /// a usable answer, so AuthProxy cannot determine the caller's tenants (HTTP 503).
    /// </summary>
    public const string ServiceUnavailable = "service-unavailable.html";

    /// <summary>
    /// The page returned when an invitation token is presented that has passed its expiry time.
    /// </summary>
    public const string InvitationExpired = "invitation-expired.html";

    /// <summary>
    /// The page returned when an invitation token is presented that is malformed or has an invalid signature.
    /// </summary>
    public const string InvitationInvalid = "invitation-invalid.html";

    /// <summary>
    /// The page returned when an authenticated user attempts to accept an invitation but the subject
    /// is already associated with an existing user.
    /// </summary>
    public const string InvitationSubjectAlreadyExists = "invitation-subject-already-exists.html";

    /// <summary>
    /// The page returned when an authenticated user attempts to accept an invitation with an account
    /// whose verified email does not match the email the invitation was issued for.
    /// </summary>
    public const string InvitationEmailMismatch = "invitation-email-mismatch.html";

    /// <summary>
    /// The page returned when an authenticated user attempts to accept an invitation that is bound to an
    /// email address, but the identity provider supplied no address for the account at all.
    /// </summary>
    public const string InvitationEmailUnavailable = "invitation-email-unavailable.html";

    /// <summary>
    /// The page returned when a sign-in hand-off named the account it expected and the identity provider returned a
    /// different one, so no session was established.
    /// </summary>
    /// <remarks>
    /// Distinct from <see cref="InvitationEmailMismatch"/>, which answers an invitation bound to an address. This one
    /// answers a hand-off bound to a provider subject, and it is the only refusal whose remedy is the provider's own
    /// account chooser — so the page offers it, or the person is stuck with whichever account that provider defaults to.
    /// Its substitutions are <c language="text">{{signedInAccount}}</c>, <c language="text">{{expectedAccount}}</c>,
    /// <c language="text">{{expectedAccountHidden}}</c>, <c language="text">{{useAnotherAccountUrl}}</c> and
    /// <c language="text">{{useAnotherAccountHidden}}</c>.
    /// </remarks>
    public const string AccountMismatch = "account-mismatch.html";

    /// <summary>
    /// The page served when a valid invitation token is presented and multiple identity providers
    /// are configured.  The page reads the <c language="text">.cratis-providers</c> cookie injected by the proxy
    /// and renders a sign-in button for each available provider.
    /// </summary>
    public const string InvitationSelectProvider = "invitation-select-provider.html";

    /// <summary>
    /// The page served when an unauthenticated user reaches the proxy and multiple identity
    /// providers are configured.  The page reads the <c language="text">.cratis-providers</c> cookie injected
    /// by the proxy and renders a sign-in button for each available provider.
    /// </summary>
    public const string SelectProvider = "select-provider.html";

    /// <summary>
    /// The page served when tenant selection is enabled and the authenticated user has no selected tenant.
    /// The page reads the <c language="text">.cratis-tenants</c> cookie injected by the proxy and renders a selectable list.
    /// </summary>
    public const string SelectTenant = "select-tenant.html";

    /// <summary>
    /// The page served when an unauthenticated user reaches a lobby-mode proxy without a
    /// valid invitation token or pending invite cookie.
    /// </summary>
    public const string InvitationRequired = "invitation-required.html";

    /// <summary>
    /// The page returned when a credential-link callback completes without the application having recorded
    /// the link — the exchange could not be performed, or the application refused it — and when the
    /// provider round-trip of a link challenge fails. It broadcasts the failure on the link flow's
    /// <c language="text">BroadcastChannel</c> so an embedding selection page can offer a retry.
    /// </summary>
    /// <remarks>
    /// Deliberately generic: the same page answers every cause, so a caller cannot tell "the provider
    /// identity is unknown" from "the account does not exist" or "the endpoint was unreachable". The cause
    /// is logged for the operator instead.
    /// </remarks>
    public const string LinkFailed = "link-failed.html";

    /// <summary>
    /// The provider-selection page of the credential-link flow, served at <c language="text">/.cratis/link</c> for the
    /// product to embed in a modal <c language="text">iframe</c>. It lists the configured providers, opens the chosen
    /// provider's link challenge in a separate top-level window — external identity providers refuse to
    /// render framed — and reports the outcome to its parent once the flow's <c language="text">BroadcastChannel</c>
    /// delivers it.
    /// </summary>
    public const string LinkSelectProvider = "link-select-provider.html";

    /// <summary>
    /// The confirmation page a navigation to a provider's link path is answered with. Its form posts back to the
    /// same path with an antiforgery token, and only that post starts the provider challenge.
    /// </summary>
    public const string LinkConfirm = "link-confirm.html";

    /// <summary>
    /// The page a completed credential link ends on, served at <c language="text">/.cratis/link/complete</c>. It
    /// broadcasts the completion on the link flow's <c language="text">BroadcastChannel</c> and closes its window.
    /// </summary>
    public const string LinkComplete = "link-complete.html";

    /// <summary>
    /// The page where a person enters the e-mail address a code is sent to.
    /// </summary>
    public const string CodeEmail = "code-email.html";

    /// <summary>
    /// The page where a person enters the code they received.
    /// </summary>
    public const string CodeVerify = "code-verify.html";
}
