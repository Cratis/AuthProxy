// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the configuration for a single service that the auth proxy can route to.
/// </summary>
public class Service
{
    /// <summary>
    /// The time AuthProxy waits for the identity endpoint of a service that states no timeout of its own and
    /// treats its answer as an authorization decision.
    /// </summary>
    /// <remarks>
    /// Matched to the back-channel client-credentials verifier, which is the same shape of call — a
    /// synchronous request to a backing service standing between a caller and a decision.
    /// </remarks>
    public static readonly TimeSpan DefaultIdentityVerificationTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets optional Arc v1 signing for proxied requests, bearer routes and identity-details calls to this service.
    /// </summary>
    public ForwardedIdentitySigning? ForwardedIdentity { get; set; }

    /// <summary>
    /// Gets or sets the backend (API) endpoint for this service.
    /// </summary>
    public ServiceEndpoint? Backend { get; set; }

    /// <summary>
    /// Gets or sets the frontend (SPA / static assets) endpoint for this service.
    /// </summary>
    public ServiceEndpoint? Frontend { get; set; }

    /// <summary>
    /// Gets or sets the host names that route requests to this service, without a <c language="text">Service-ID</c> header
    /// or <c language="text">service</c> query parameter. An entry is a host name with an optional port
    /// (<c language="text">reporting.example.com</c> or <c language="text">reporting.example.com:8443</c>); an entry without a
    /// port matches every port. Matching is case-insensitive.
    /// </summary>
    /// <remarks>
    /// A host match is the default for that host: an explicit <c language="text">Service-ID</c> header or
    /// <c language="text">service</c> query parameter still selects another service, so a frontend can keep naming the
    /// backend it calls. Combined with <see cref="PathPrefix"/>, the service only answers for the prefix on these
    /// hosts. No two services may claim the same host without a path prefix telling them apart.
    /// </remarks>
    public IList<string> Hosts { get; set; } = [];

    /// <summary>
    /// Gets or sets whether this service is reached through the plain catch-all routes - every path no other service
    /// claims - although other services are configured.
    /// </summary>
    /// <remarks>
    /// A deployment with exactly one service, declaring neither <see cref="Hosts"/> nor a <see cref="PathPrefix"/>, gets
    /// the catch-all routes for it without saying so. Adding a second service - a gRPC endpoint under its own prefix, say -
    /// would otherwise take them away and leave the first reachable only by a service-selection header. Set this on the
    /// first to keep them. At most one service may set it, and that service declares neither hosts nor a path prefix;
    /// every other service is then reached only through its own hosts, prefix or selection header.
    /// </remarks>
    public bool Default { get; set; }

    /// <summary>
    /// Gets or sets the path prefix that routes requests to this service, for example <c language="text">/reporting</c>.
    /// Every request under the prefix goes to this service: <c language="text">{PathPrefix}/api/...</c> to the backend, and
    /// everything else under the prefix to the frontend.
    /// </summary>
    /// <remarks>
    /// A path prefix claims its part of the URL: it takes precedence over the <c language="text">Service-ID</c> header and
    /// the <c language="text">service</c> query parameter. It must be a rooted path of literal segments, must not overlap
    /// another service's prefix on the same hosts, and must not cover AuthProxy's own paths or <c language="text">/api</c>.
    /// </remarks>
    public string PathPrefix { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether <see cref="PathPrefix"/> is removed from the forwarded path.
    /// Defaults to <see langword="false"/>: the service receives the path exactly as requested and serves itself
    /// under the prefix (for example with <c language="text">UsePathBase</c>).
    /// </summary>
    /// <remarks>
    /// When <see langword="true"/>, <c language="text">/reporting/api/orders</c> is forwarded as <c language="text">/api/orders</c> and
    /// the removed prefix is sent in <c language="text">X-Forwarded-Prefix</c>, so a backend that honors forwarded headers
    /// can restore it as its path base.
    /// </remarks>
    public bool StripPathPrefix { get; set; }

    /// <summary>
    /// Gets or sets the registration endpoint for this service.
    /// This is currently used by the lobby configuration to identify where new users should be sent
    /// after the AuthProxy registration flow completes.
    /// </summary>
    public ServiceEndpoint? Registration { get; set; }

    /// <summary>
    /// Gets or sets how long a request proxied to this service's backend or frontend may sit idle — with no
    /// bytes moving in either direction — before the proxy cancels it. Leave unset to use the root
    /// <see cref="AuthProxy.ActivityTimeout"/>, which itself defaults to
    /// <see cref="AuthProxy.DefaultActivityTimeout"/>.
    /// </summary>
    /// <remarks>
    /// A long-lived stream (WebSocket, Server-Sent Events) is cut once it has been quiet for longer than this,
    /// so set it above the longest silence the backend can leave between messages — or have the backend send a
    /// heartbeat more often than that. <see cref="ServiceEndpoint.ActivityTimeout"/> narrows it to the backend
    /// or the frontend alone. Must be between 1 and <see cref="int.MaxValue"/> milliseconds
    /// (about 24.8 days), inclusive.
    /// </remarks>
    public TimeSpan? ActivityTimeout { get; set; }

    /// <summary>
    /// Gets or sets whether to add the session start and the sign-in provider to the principal envelope
    /// for this service. Off by default.
    /// </summary>
    public bool ForwardSessionContext { get; set; }

    /// <summary>
    /// Gets or sets the request paths on this service that are served to unauthenticated callers.
    /// </summary>
    /// <remarks>
    /// Without this, every path behind the proxy requires a session: an unauthenticated request is
    /// answered by <c language="text">SelectProviderMiddleware</c> with the provider-selection page — at <c language="text">HTTP 200</c>,
    /// so a non-browser caller records success and never retries — and any request that does reach the
    /// reverse proxy is refused by the default authorization policy. An application that legitimately
    /// serves some paths anonymously (a magic-link landing page, a signed-token report, a public webhook
    /// receiver) has no way to express that. Listing those paths here does.
    /// <para>
    /// Each entry is a path prefix, matched case-insensitively on segment boundaries exactly like the
    /// built-in invite / registration / authentication-UI paths: <c language="text">/portal</c> matches <c language="text">/portal</c> and
    /// <c language="text">/portal/anything</c>, but not <c language="text">/portalx</c>. Because it is a prefix, an entry covers
    /// everything below it, so name the specific leaf path whenever a sibling under the same parent is not
    /// public. An entry that is not a plain rooted path of literal segments — blank, unrooted, the bare
    /// <c language="text">/</c>, or carrying a route-template character — is discarded, leaving that path authenticated.
    /// See <see cref="AnonymousPaths.TryNormalize"/> for the exact rule.
    /// </para>
    /// <para>
    /// This does not weaken the identity boundary. Requests still flow through AuthProxy, so
    /// <c language="text">TenancyMiddleware</c> strips inbound <c language="text">x-ms-client-principal*</c> and <c language="text">x-cratis-tenant-id</c> (and legacy <c language="text">Tenant-ID</c>) headers
    /// as it does for every request, and no principal headers are injected for a caller with no session.
    /// The application stays responsible for authorizing these paths — this only stops the proxy from
    /// demanding a login before the application is ever reached.
    /// </para>
    /// </remarks>
    public IList<string> AnonymousPaths { get; set; } = [];

    /// <summary>
    /// Gets or sets the anonymous paths on this service for which the <c language="text">Authorization</c> header the caller sent is forwarded unchanged.
    /// </summary>
    /// <remarks>
    /// Every anonymous path removes the caller's <c language="text">Authorization</c> header by default. An entry here opts one path
    /// back in, for a backend that validates a token on its own anonymous surface. Each entry must also be listed in
    /// <see cref="AnonymousPaths"/> (the same normalized prefix, matched case-insensitively); an entry that is not, that is
    /// refused, or that is combined with <see cref="CallerAuthorizationHeaderForwarding.Strip"/> stops the host at startup.
    /// <para>
    /// Only the header value is forwarded. AuthProxy does not validate it, never derives a principal or tenant from it,
    /// and still removes every forwarded identity, tenant, actor, on-behalf and signature header. The backend is
    /// responsible for validating the token.
    /// </para>
    /// </remarks>
    public IList<string> PassCallerAuthorizationPaths { get; set; } = [];

    /// <summary>Gets or sets the service-relative paths that may be forwarded; empty permits any path not denied.</summary>
    /// <remarks>
    /// Both lists are opt-in: when both are empty, forwarding is unchanged. Paths are relative to the endpoint
    /// BaseUrl, after optional StripPathPrefix removal. Deny rules win. When either list is set, non-canonical
    /// request paths are refused. This is not an authentication exemption and does not govern AuthProxy's own
    /// calls, such as /.cratis/me, tenant verification or registration.
    /// </remarks>
    public IList<ForwardingPathRule> ForwardedPaths { get; set; } = [];

    /// <summary>Gets or sets opt-in authentication-age rules for this service's protected paths.</summary>
    /// <remarks>Anonymous paths are not affected. A null or empty array preserves existing session behavior.</remarks>
    public IList<FreshAuthenticationRule>? FreshAuthentication { get; set; }

    /// <summary>Gets or sets the operator attestation that the backend does not support HTTP method overrides.</summary>
    /// <remarks>
    /// Required when any fresh-authentication rule lists methods. Set this only after enforcing that the backend
    /// does not reinterpret methods through headers, query strings, bodies or other tunnelling mechanisms.
    /// Defaults to <see langword="false"/>; rules covering all methods do not require this attestation.
    /// </remarks>
    public bool FreshAuthenticationMethodOverrideUnsupported { get; set; }

    /// <summary>Gets or sets the service-relative paths that must never be forwarded.</summary>
    /// <remarks>
    /// Deny rules take precedence over allow rules, including for authenticated callers. Paths and opt-in
    /// behavior follow <see cref="ForwardedPaths"/>; AuthProxy's own calls remain outside this policy.
    /// </remarks>
    public IList<ForwardingPathRule> DeniedPaths { get; set; } = [];

    /// <summary>
    /// Gets or sets the authorization requirements that apply to requests routed to this service.
    /// </summary>
    /// <remarks>
    /// These are applied <em>in addition to</em> any declared at the root — a service can narrow who gets
    /// in, never widen it. Leave unset to require only what the root requires.
    /// <para>
    /// The service a request targets is resolved the way the route table resolves it: by
    /// <see cref="PathPrefix"/> and <see cref="Hosts"/>, by the <c language="text">x-cratis-microservice</c> header
    /// (or the legacy <c language="text">Service-ID</c>) or the <c language="text">service</c> query parameter,
    /// or as the single configured service. A request in a multi-service deployment that matches no service
    /// matches no service route either, so only the root requirements apply to it.
    /// </para>
    /// </remarks>
    public Authorization? Authorization { get; set; }

    /// <summary>
    /// Gets or sets whether to call the <c language="text">/.cratis/me</c> identity endpoint on this service
    /// to enrich the identity details cookie. Defaults to <see langword="true"/> when a Backend is configured.
    /// </summary>
    public bool? ResolveIdentityDetails { get; set; }

    /// <summary>
    /// Gets or sets what this service's <c language="text">/.cratis/me</c> answer means. Defaults to
    /// <see cref="IdentityVerificationMode.Required"/>, which fails closed.
    /// </summary>
    /// <remarks>
    /// <see cref="ResolveIdentityDetails"/> decides whether the endpoint is called; this decides what the
    /// answer is worth. They are deliberately separate settings because they are separate questions — a
    /// service can be asked for details it is allowed to fail to supply, or asked for a decision it is not.
    /// <para>
    /// The default is <see cref="IdentityVerificationMode.Required"/>: a service that takes part in identity
    /// resolution is asked for a decision, and every failure to obtain a positive verdict denies the request.
    /// That is the point — but it also means an outage of that one service takes the whole proxied surface
    /// down with it, deliberately, rather than serving callers whose access nobody could confirm. A service
    /// that does not answer <c language="text">/.cratis/me</c> with an authorization verdict, or does not answer it at
    /// all, states <see cref="IdentityVerificationMode.BestEffort"/> to use the endpoint for enrichment only,
    /// or sets <see cref="ResolveIdentityDetails"/> to <see langword="false"/> so the endpoint is never
    /// called. The setting has no effect on a service that declares no backend or opts out of identity
    /// resolution, because no endpoint is called for it.
    /// </para>
    /// <para>
    /// When several services take part, every one of them declaring
    /// <see cref="IdentityVerificationMode.Required"/> has to answer with an explicit positive. Requirements
    /// are added together and never widened, the same way service authorization requirements compose.
    /// </para>
    /// </remarks>
    public IdentityVerificationMode IdentityVerification { get; set; } = IdentityVerificationMode.Required;

    /// <summary>
    /// Gets or sets how long AuthProxy waits for this service's <c language="text">/.cratis/me</c> answer before treating
    /// the call as failed. Leave unset to let the mode decide — see
    /// <see cref="EffectiveIdentityVerificationTimeout"/>. Set to zero or a negative value to leave the wait
    /// unbounded.
    /// </summary>
    /// <remarks>
    /// A stated value is honored in both modes. It is deliberately nullable rather than defaulted, because
    /// "the deployment asked for ten seconds" and "the deployment said nothing" are different facts and only
    /// the second one may be answered differently per mode.
    /// </remarks>
    public TimeSpan? IdentityVerificationTimeout { get; set; }

    /// <summary>
    /// Gets how long AuthProxy actually waits for this service's <c language="text">/.cratis/me</c> answer.
    /// </summary>
    /// <remarks>
    /// A bound on the wait is a property of fail-closed verification, not of enrichment, so an unstated
    /// timeout resolves per mode. Because <see cref="IdentityVerificationMode.Required"/> is the default, an
    /// unstated timeout on an unstated mode resolves to <see cref="DefaultIdentityVerificationTimeout"/>.
    /// <para>
    /// Under <see cref="IdentityVerificationMode.Required"/> the call stands between a caller and a
    /// decision. Without a bound it inherits the ambient 100-second client default, so a service that
    /// accepts connections and then stops answering holds every authenticated request open for a minute and
    /// a half each — a denial-of-service surface on its own, and the difference between a bounded refusal
    /// and an unbounded hang. <see cref="DefaultIdentityVerificationTimeout"/> applies.
    /// </para>
    /// <para>
    /// Under <see cref="IdentityVerificationMode.BestEffort"/> the call only enriches, and earlier releases
    /// waited on the ambient client default. Imposing a shorter bound nobody asked for would not
    /// refuse anything — it would admit the caller with that service's details silently missing, which is a
    /// worse failure than the slow answer it replaces because nothing downstream can tell the difference.
    /// The released wait is kept until a deployment states otherwise.
    /// </para>
    /// <para>
    /// The wait is bound to the caller's own request lifetime in both modes, so a client that goes away
    /// stops occupying the proxy whatever this resolves to.
    /// </para>
    /// </remarks>
    public TimeSpan EffectiveIdentityVerificationTimeout =>
        IdentityVerificationTimeout
        ?? (IdentityVerification == IdentityVerificationMode.Required ? DefaultIdentityVerificationTimeout : TimeSpan.Zero);

    /// <summary>
    /// Gets a value indicating whether this service's identity endpoint is called at all.
    /// </summary>
    /// <remarks>
    /// The rule is the one the resolver has always applied — a service takes part when it declares a backend
    /// and has not opted out — and it is stated here because two places now depend on the same answer: the
    /// resolver, deciding whom to ask, and the authorization cache, deciding whether a positive may be
    /// sealed into a cookie at all. They must never disagree about it.
    /// </remarks>
    public bool ParticipatesInIdentityResolution => Backend is not null && !Tenantless && (ResolveIdentityDetails ?? true);

    /// <summary>
    /// Gets or sets whether this service is served to a signed-in person without an organization, such as the lobby where an
    /// invited person sets up their account before they belong to one.
    /// </summary>
    /// <remarks>
    /// A request routed to the service resolves no tenant, is never refused for lacking one or sent to tenant selection,
    /// and forwards no tenant. Sign-in is still required: the service gets the caller's identity and nothing else. The
    /// service takes no part in identity resolution, which is asked per tenant. It must be reached through its own
    /// <see cref="Hosts"/> or <see cref="PathPrefix"/> and must not be the <see cref="Default"/> service, so that a
    /// tenantless request can never reach the application's own routes.
    /// </remarks>
    public bool Tenantless { get; set; }

    /// <summary>
    /// Gets or sets the endpoints that contribute roles to this service's callers, asked in order after the service's own
    /// <c language="text">/.cratis/me</c>. Empty by default, which leaves the forwarded roles exactly as the session carries them.
    /// </summary>
    /// <remarks>
    /// The roles the authorities answer are added to the session's own roles and forwarded to this service only. They
    /// are asked for browser sessions and for requests on this service's bearer routes.
    /// </remarks>
    public IList<RoleAuthority> RoleAuthorities { get; set; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether the <c language="text">roles</c> this service's own <c language="text">/.cratis/me</c>
    /// answers are forwarded back to it. Defaults to <see langword="false"/>: a service's answer never grants a role.
    /// </summary>
    public bool TrustServiceRoles { get; set; }

    /// <summary>
    /// Gets a value indicating whether anything besides the session contributes roles to this service's callers.
    /// </summary>
    public bool HasRoleSources => RoleAuthorities.Count > 0 || (TrustServiceRoles && ParticipatesInIdentityResolution);

    /// <summary>
    /// Gets or sets the access token AuthProxy obtains for the signed-in user and forwards to this service's
    /// backend as <c language="text">Authorization: Bearer</c>. When absent, no user token is forwarded.
    /// </summary>
    /// <remarks>
    /// Only requests authenticated by the AuthProxy session get a token, and only on the routes to
    /// <see cref="Backend"/>. When no token can be obtained, the request is refused with
    /// <c language="text">401</c> rather than forwarded without one.
    /// </remarks>
    public ServiceAccessToken? AccessToken { get; set; }

    /// <summary>
    /// Gets or sets whether the <c language="text">Authorization</c> header a caller sent is forwarded to this service.
    /// Defaults to <see cref="CallerAuthorizationHeaderForwarding.Default"/>.
    /// </summary>
    /// <remarks>
    /// By default the header is removed on requests authenticated by the AuthProxy session and kept on requests with no
    /// session. <see cref="CallerAuthorizationHeaderForwarding.Forward"/> keeps it everywhere and
    /// <see cref="CallerAuthorizationHeaderForwarding.Strip"/> removes it everywhere. A token AuthProxy obtains through
    /// <see cref="AccessToken"/> is always forwarded.
    /// </remarks>
    public CallerAuthorizationHeaderForwarding CallerAuthorizationHeader { get; set; } = CallerAuthorizationHeaderForwarding.Default;

    /// <summary>
    /// Gets or sets the back-channel client-credentials configuration for this service.
    /// When configured, AuthProxy can verify client credentials against the service and mint scoped bearer tokens.
    /// </summary>
    public ServiceClientCredentials? ClientCredentials { get; set; }

    /// <summary>
    /// Gets or sets the path prefixes on this service that are authenticated by an access token from an external
    /// authorization server rather than by a browser session.
    /// </summary>
    /// <remarks>
    /// Each route is forwarded to the service's <see cref="Backend"/>. Leave empty to keep every path on the
    /// browser-session model.
    /// </remarks>
    public IList<BearerRoute> BearerRoutes { get; set; } = [];

    /// <summary>
    /// Gets or sets the optional sign-in callback for this service.
    /// When set, AuthProxy notifies the service server-to-server when a user signs in and when a returning user's
    /// session makes its first request. Leave unset — the default — and the service is never called.
    /// </summary>
    public SignInCallback? SignInCallback { get; set; }
}
