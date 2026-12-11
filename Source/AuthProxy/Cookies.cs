// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy;

/// <summary>
/// Represents well-known cookie names used by the ingress.
/// </summary>
public static class Cookies
{
    /// <summary>
    /// Cookie holding the enriched identity details from the application's identity provider endpoint.
    /// Intentionally <em>not</em> HTTP-only so client-side script can render the signed-in user, and
    /// therefore never evidence of anything — see <see cref="IdentityAuthorization"/>.
    /// </summary>
    public const string Identity = ".cratis-identity";

    /// <summary>
    /// HTTP-only cookie holding the sealed record that a principal was authorized in a tenant, used to
    /// skip the <c language="text">/.cratis/me</c> authorization call on subsequent requests.
    /// </summary>
    /// <remarks>
    /// Separate from <see cref="Identity"/> precisely because that one is readable and writable by the
    /// client. This carries the authorization decision, so it is sealed with data protection and bound to
    /// the principal and tenant it was issued for.
    /// </remarks>
    public const string IdentityAuthorization = ".cratis-identity-authorization";

    /// <summary>
    /// Short-lived HTTP-only cookie holding the protected record that a capability was admitted, used by a
    /// deployment that answers nothing until one has been.
    /// </summary>
    /// <remarks>
    /// It carries the transaction and challenge of the presentation that was admitted, and never the
    /// capability itself nor anything derived from it — what is in the browser is the record of an answer,
    /// not the thing that produced it.
    /// </remarks>
    public const string EntryTransaction = ".cratis-entry";

    /// <summary>
    /// HTTP-only cookie marking an on-behalf session, kept apart from the actor's own session cookie.
    /// </summary>
    /// <remarks>
    /// It carries the protected session record — who is acting, for whom, in which tenant, for which issue — and
    /// never the represented user's identity or any credential. It is worth nothing without the actor's own session:
    /// a request whose signed-in caller is not the actor it names ends the on-behalf session instead of using it.
    /// </remarks>
    public const string OnBehalf = ".cratis-on-behalf";

    /// <summary>
    /// Short-lived HTTP-only cookie used to carry the invite token across the OIDC redirect.
    /// </summary>
    public const string InviteToken = ".cratis-invite";

    /// <summary>
    /// Short-lived HTTP-only cookie holding AuthProxy's protected invitation transaction and challenge.
    /// </summary>
    public const string InvitationEntryState = ".cratis-invite-state";

    /// <summary>
    /// Short-lived HTTP-only cookie used to carry an in-flight registration across the OIDC redirect.
    /// </summary>
    public const string Registration = ".cratis-registration";

    /// <summary>
    /// Short-lived HTTP-only cookie holding the protected account a refused sign-in hand-off expected, so the retry
    /// carries the same check instead of accepting the next account the provider happens to return.
    /// </summary>
    /// <remarks>
    /// It carries the provider key, the provider subject and the hint the hand-off's verified envelope disclosed, and
    /// never a credential. It is worth nothing on its own: it can only ever refuse a sign-in, never establish one.
    /// </remarks>
    public const string ExpectedAccount = ".cratis-expected-account";

    /// <summary>
    /// Short-lived cookie injected by the proxy when serving the invitation provider-selection page.
    /// Contains a JSON array of <c language="text">OidcProviderInfo</c> objects so the page can render
    /// per-provider sign-in links without a separate HTTP round-trip.
    /// This cookie is intentionally <em>not</em> HTTP-only so that client-side script can read it.
    /// </summary>
    public const string Providers = ".cratis-providers";

    /// <summary>
    /// Short-lived cookie injected by the proxy when serving the tenant-selection page.
    /// Contains a JSON array of tenant options (<c language="text">id</c> and <c language="text">name</c>) so the page can render
    /// without calling the tenant endpoint directly.
    /// This cookie is intentionally <em>not</em> HTTP-only so that client-side script can read it.
    /// </summary>
    public const string Tenants = ".cratis-tenants";

    /// <summary>
    /// Cookie that stores the selected tenant identifier for subsequent requests.
    /// </summary>
    public const string Tenant = ".cratis-tenant";

    /// <summary>
    /// HTTP-only cookie holding the sealed rehearsal the signed-in account selected. It is bound to that account and
    /// is worth nothing on its own: the selection is confirmed against the application before it is forwarded.
    /// </summary>
    public const string Rehearsal = ".cratis-rehearsal";

    /// <summary>
    /// HTTP-only cookie holding the sealed availability overrides (the v1 bitset) the signed-in account chose. It is
    /// bound to that account, and the overrides are forwarded only within the permission the application confirmed.
    /// </summary>
    public const string AvailabilityOverrides = ".cratis-availability-overrides";

    /// <summary>
    /// Short-lived HTTP-only cookie used to carry the validated final post-logout redirect target across
    /// the RP-initiated logout round-trip to the identity provider's end-session endpoint and back to the
    /// logout callback (<see cref="WellKnownPaths.LogoutCallback"/>).
    /// </summary>
    public const string LogoutRedirect = ".cratis-logout";

    /// <summary>
    /// Name prefix of the transient correlation cookie the ASP.NET Core OAuth/OIDC middleware writes for
    /// every sign-in handshake. Each carries a random per-attempt suffix, so an abandoned handshake leaves
    /// one behind; they are cleared on logout by matching this prefix.
    /// </summary>
    public const string CorrelationPrefix = ".AspNetCore.Correlation.";

    /// <summary>
    /// Name prefix of the transient nonce cookie the ASP.NET Core OpenID Connect middleware writes for every
    /// sign-in handshake. Like <see cref="CorrelationPrefix"/> it carries a random suffix and is cleared on
    /// logout by matching this prefix.
    /// </summary>
    public const string NoncePrefix = ".AspNetCore.OpenIdConnect.Nonce.";

    /// <summary>
    /// Name prefix of the per-service affinity cookies. Each is HTTP-only and data-protected, names a replica of
    /// the service's backend, and carries no identity.
    /// </summary>
    public const string AffinityPrefix = ".cratis-affinity-";

    /// <summary>
    /// Strict, HTTP-only cookie holding the antiforgery token of the proxy's own forms. Named explicitly so it can
    /// never collide with an antiforgery cookie of a proxied service, and removed from requests forwarded to services.
    /// </summary>
    public const string Antiforgery = ".cratis-antiforgery";

    /// <summary>
    /// Gets the name of the affinity cookie of a service.
    /// </summary>
    /// <param name="serviceKey">The lower-cased service key.</param>
    /// <returns>The cookie name.</returns>
    public static string AffinityFor(string serviceKey) => AffinityPrefix + serviceKey;
}
