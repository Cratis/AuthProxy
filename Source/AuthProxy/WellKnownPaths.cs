// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy;

/// <summary>
/// Represents well-known URL paths used by the ingress.
/// </summary>
public static class WellKnownPaths
{
    /// <summary>
    /// The path prefix under which AuthProxy answers its own endpoints. Everything below it belongs to the
    /// proxy rather than to a service, so it can never be routed to a backend.
    /// </summary>
    public const string Cratis = "/.cratis";

    /// <summary>
    /// The path prefix the authentication handlers use for provider callbacks. The provider scheme is
    /// appended directly rather than as a segment (e.g. <c language="text">/signin-microsoft</c>).
    /// </summary>
    public const string SignInPrefix = "/signin-";

    /// <summary>
    /// The well-known path for the Cratis identity details endpoint on a microservice.
    /// </summary>
    public const string IdentityDetails = "/.cratis/me";

    /// <summary>
    /// The well-known path for the OIDC providers endpoint.
    /// Returns a JSON array of <c language="text">OidcProviderInfo</c> objects.
    /// </summary>
    public const string Providers = "/.cratis/providers";

    /// <summary>
    /// The well-known path prefix for initiating a login flow for a specific provider.
    /// Append the scheme name to complete the URL (e.g. <c language="text">/.cratis/login/microsoft</c>).
    /// </summary>
    public const string LoginPrefix = "/.cratis/login";

    /// <summary>
    /// The well-known token endpoint for the back-channel client-credentials flow.
    /// </summary>
    public const string Token = "/.cratis/token";

    /// <summary>
    /// The well-known back-channel endpoint on which an allow-listed service obtains a signed-in person's access token at an
    /// OAuth provider.
    /// </summary>
    public const string ProviderTokens = "/.cratis/provider-tokens";

    /// <summary>
    /// The well-known path for the login selection page served by the Web project.
    /// Unauthenticated users are redirected here when multiple providers are configured.
    /// </summary>
    public const string LoginPage = "/.cratis/select-provider";

    /// <summary>
    /// The well-known path used by the tenant-selection page to submit the chosen tenant.
    /// </summary>
    public const string SelectTenant = "/.cratis/select-tenant";

    /// <summary>
    /// The well-known path a signed-in user posts to, to select a rehearsal (<c language="text">{ "rehearsal": "Staging" }</c>)
    /// or to leave one (<c language="text">{ "rehearsal": null }</c>).
    /// </summary>
    public const string SelectRehearsal = "/.cratis/select-rehearsal";

    /// <summary>
    /// The well-known path a signed-in user posts to, to set availability overrides
    /// (<c language="text">{ "overrides": "v1...." }</c>) or to clear them (<c language="text">{ "overrides": null }</c>).
    /// </summary>
    public const string AvailabilityOverrides = "/.cratis/availability-overrides";

    /// <summary>
    /// The well-known path that tells a tool what may be switched behind AuthProxy, and which lock is closed when
    /// something may not.
    /// </summary>
    public const string Switching = "/.cratis/switching";

    /// <summary>
    /// The application's rehearsal confirmation endpoint, called by AuthProxy with the signed identity. It is served by
    /// the application, not by AuthProxy.
    /// </summary>
    public const string RehearsalsSelectable = "/.cratis/rehearsals/selectable";

    /// <summary>
    /// The well-known path that logs the current user out. It initiates a full-chain logout: when the
    /// session was established through an OIDC provider it redirects the browser to that provider's
    /// end-session endpoint (RP-initiated logout), otherwise it clears the local session directly. The
    /// final destination is supplied in the <c language="text">redirect</c> query-string parameter.
    /// </summary>
    public const string Logout = "/.cratis/logout";

    /// <summary>
    /// The well-known path the identity provider redirects back to after an RP-initiated logout completes.
    /// It clears every AuthProxy-generated cookie and redirects to the validated final <c language="text">redirect</c>
    /// target that was carried across the round-trip. Must be a segment under <see cref="Logout"/> so the
    /// logout middleware can distinguish it from the initiation request.
    /// </summary>
    public const string LogoutCallback = "/.cratis/logout/callback";

    /// <summary>
    /// The well-known path prefix for initiating a session-preserving link flow for a specific provider.
    /// Append the scheme name to complete the URL (e.g. <c language="text">/.cratis/link/github</c>).
    /// Unlike <see cref="LoginPrefix"/>, the link flow authenticates a second provider identity for the
    /// already signed-in user <em>without</em> replacing the primary authentication cookie/session.
    /// The bare path (no scheme) serves the flow's embeddable provider-selection page.
    /// </summary>
    public const string Link = "/.cratis/link";

    /// <summary>
    /// The well-known path a completed credential link lands on. It serves the flow's completion page,
    /// which broadcasts the outcome to the embedding selection page and closes its window. The segment is
    /// reserved — a provider scheme can never be named <c language="text">complete</c>.
    /// </summary>
    public const string LinkComplete = "/.cratis/link/complete";

    /// <summary>
    /// The well-known path prefix of the on-behalf session surface. On AuthProxy, a <c language="text">GET</c> of the bare
    /// path describes the caller's current on-behalf session. On the application's backend, the paths below it are
    /// the grant check and the session notifications AuthProxy calls.
    /// </summary>
    public const string OnBehalf = "/.cratis/on-behalf";

    /// <summary>
    /// The well-known AuthProxy path an actor <c language="text">POST</c>s to in order to start an on-behalf session.
    /// </summary>
    public const string OnBehalfStart = "/.cratis/on-behalf/start";

    /// <summary>
    /// The well-known AuthProxy path an actor <c language="text">POST</c>s to in order to end their on-behalf session.
    /// </summary>
    public const string OnBehalfEnd = "/.cratis/on-behalf/end";

    /// <summary>
    /// The well-known path of the grant check on the application's backend.
    /// </summary>
    public const string OnBehalfGrants = "/.cratis/on-behalf/grants";

    /// <summary>
    /// The well-known path on the application's backend that is told an on-behalf session started.
    /// </summary>
    public const string OnBehalfSessionStarted = "/.cratis/on-behalf/sessions/started";

    /// <summary>
    /// The well-known path on the application's backend that is told an on-behalf session ended.
    /// </summary>
    public const string OnBehalfSessionEnded = "/.cratis/on-behalf/sessions/ended";

    /// <summary>
    /// The well-known path prefix that triggers invite-token handling.
    /// Append the token to complete the URL (e.g. <c language="text">/invite/&lt;token&gt;</c>).
    /// </summary>
    public const string InvitePathPrefix = "/invite";

    /// <summary>
    /// The well-known path that triggers the registration flow.
    /// </summary>
    public const string Registration = "/register";

    /// <summary>
    /// The request path prefix under which custom pages (error pages, login UI, etc.) are served as static files.
    /// All requests under this prefix are always allowed anonymously.
    /// </summary>
    public const string Pages = "/_pages";

    /// <summary>
    /// The path prefixes under <see cref="Cratis"/> that AuthProxy itself serves. Each covers the prefix and every
    /// path beneath it. Everything else under <see cref="Cratis"/> belongs to the service behind the proxy
    /// (for example Arc's <c language="text">/.cratis/queries</c> and <c language="text">/.cratis/commands</c>) and is forwarded to it.
    /// </summary>
    public static readonly string[] AuthProxyOwned =
    [
        IdentityDetails,
        Providers,
        LoginPrefix,
        Token,
        ProviderTokens,
        LoginPage,
        SelectTenant,
        SelectRehearsal,
        AvailabilityOverrides,
        Switching,
        Logout,
        Link,
        OnBehalf,
    ];
}
