---
title: "Aspire Hosting Integration"
description: "Host AuthProxy in a .NET Aspire app model as a container or project resource, and configure services, admission, authentication and tenancy from code."
---

# Aspire Hosting Integration

The `Cratis.AuthProxy.Aspire` NuGet package adds first-class .NET Aspire support for AuthProxy.
Instead of configuring environment variables by hand, you wire up authentication, tenancy, and
service routing with a concise fluent API in your `AppHost`.

## Installation

```bash
dotnet add package Cratis.AuthProxy.Aspire
```

## Adding AuthProxy as a container resource

This is the typical path for external consumers who run AuthProxy from Docker Hub:

```csharp
var authproxy = builder.AddAuthProxy("authproxy", tag: "latest")
    .WithHttpEndpoint(port: 8080)
    .WithBackend("main", apiResource)
    .WithFrontend("main", webResource);
```

`AddAuthProxy` creates an `AuthProxyResource` backed by the `cratis/authproxy` Docker Hub image.
Pin `tag` to a specific release in production environments — the default `"latest"` is convenient
for local development.

## Adding AuthProxy as a project resource

When working inside the AuthProxy repository itself (or in a monorepo that includes AuthProxy
source), use `AddProject` with the same extension methods:

```csharp
var authproxy = builder.AddProject<Projects.AuthProxy>("authproxy")
    .WithBackend("main", apiResource)
    .WithFrontend("main", webResource);
```

All `With*` methods work on any `IResourceBuilder<T> where T : IResourceWithEnvironment`,
so you can mix container and project resources freely.

## Provider choices

Once the proxy resource is registered, configure its authentication provider and tenant resolution. For
example, this uses the OIDC helper with host-based tenant resolution:

```csharp
authproxy
    .WithOidcProvider(
        "Microsoft",
        OidcProviderType.Microsoft,
        authority: "https://login.microsoftonline.com/<tenant-id>/v2.0",
        clientId: "<client-id>",
        clientSecret: "<client-secret>")
    .WithHostTenantResolution();
```

## Canonical provider identity

Use the canonical provider helpers when every downstream identity path must use one explicitly selected
provider subject:

```csharp
authproxy.WithCanonicalOidcProvider(
    "Microsoft Entra",
    OidcProviderType.Microsoft,
    "https://login.microsoftonline.com/<tenant-id>/v2.0",
    clientId,
    clientSecret,
    "entra-workforce",
    "oid");
```

For OAuth providers, `WithCanonicalOAuthProvider` additionally requires the explicit issuer assigned to the
authenticated user-information flow. The `WithOidcProvider` and `WithOAuthProvider` helpers retain legacy
identity behavior.

---

## Services

Use `WithBackend` and `WithFrontend` to register the resources that AuthProxy should proxy:

```csharp
authproxy
    .WithBackend("main", apiResource)
    .WithSignedForwardingTo(apiResource)
    .WithFrontend("main", webResource);
```

Both methods accept an optional `endpointName` parameter (defaults to `"http"`) that selects
which endpoint from the target resource to forward to.

### Identity details resolution

For each service with a backend, AuthProxy calls `GET {baseUrl}/.cratis/me` after authentication
to enrich the identity cookie.  This behaviour is on by default.  To disable it for a specific
service, pass `resolveIdentityDetails: false` to `WithBackend`:

```csharp
authproxy
    .WithBackend("reporting", reportingApi, resolveIdentityDetails: false)
    .WithFrontend("reporting", reportingWeb);
```

See [Services](../configuration/services.md) for the underlying configuration model.

### Identity verification mode

A service that takes part in identity resolution is verified by default: unless the app host says otherwise,
AuthProxy treats the answer on `/.cratis/me` as an authorization decision, and anything other than an
explicit positive denies the request. The Aspire package writes the setting only when you call
`WithIdentityVerification`, so an app host that never calls it gets that default. Opt a service whose
endpoint only enriches, or does not exist, out explicitly:

```csharp
authproxy
    .WithBackend("reporting", reportingApi)
    .WithIdentityVerification("reporting", IdentityVerificationMode.BestEffort);
```

### Identity verification denials

Because a service's identity endpoint is an authorization authority unless you opt out, you can make any
denial end the caller's local AuthProxy session:

```csharp
authproxy
    .WithIdentityVerification("main", IdentityVerificationMode.Required)
    .WithSessionTerminationOnIdentityDenial();
```

`WithSessionTerminationOnIdentityDenial` is global and composes deterministically across services: calling
it more than once still writes the same enabled session setting. A denial clears AuthProxy's local session
before the existing `403` response; it does not initiate logout at the external identity provider. Omit the
call to preserve the default behavior, where the authenticated session remains active after a denial.

See [Identity verification](../configuration/services.md#identity-enrichment) for the denial matrix
and the direct configuration equivalent.

### Role authorities

`WithRoleAuthority` adds an endpoint AuthProxy asks which roles the caller has for a service, such as a Cratis
Identity host's access-control endpoint for the product behind the service. Authorities are asked in the order
they are added, and their roles are forwarded to that service only:

```csharp
authproxy
    .WithBackend("main", api)
    .WithRoleAuthority("main", "identity", identity, "/.cratis/access/7c4d2a1e-3f60-4b8e-9b51-2f0c8d6a9e13/me");
```

An authority only contributes roles unless you pass `IdentityVerificationMode.Required`, which makes its answer a
decision the way a `Required` service's `/.cratis/me` is. An overload takes an absolute URL instead of a resource.
See [Role authorities](../configuration/services.md#role-authorities) for what is sent, what each answer does and
how long roles are remembered.

### Readable identity cookie

```csharp
authproxy.WithoutIdentityDetailsCookie();
```

This sets the global `Session:EmitIdentityDetailsCookie` setting to `false`. AuthProxy stops writing the
script-readable `.cratis-identity` cookie and expires any copy a browser still sends. Identity verification
and the sealed authorization record are unaffected. Call it only once every frontend reads identity from
`/.cratis/me`. See [The two identity cookies](../configuration/authentication.md#the-two-identity-cookies).

### Anonymous paths

Declare the request paths on a service that should be served without a session — a magic-link
landing page, a signed-token report, a public webhook receiver. Call `WithAnonymousPaths` once
per service; each call accumulates entries:

```csharp
authproxy.WithAnonymousPaths("main", "/welcome", "/api/webhooks/payments");
```

Each entry is a rooted path prefix, matched case-insensitively on segment boundaries — `/welcome`
covers `/welcome` and `/welcome/anything`, but not `/welcomex`. AuthProxy still strips inbound
identity headers on these paths and the application remains responsible for authorizing them.

See [Anonymous paths](../configuration/services.md#anonymous-paths) for the full matching rules
and what the flag does and does not change.

### Activity timeout

A proxied request that sits idle — no bytes in either direction — for five minutes is cancelled, which
also ends a quiet WebSocket or Server-Sent Events stream. Raise the limit for every service, or for one:

```csharp
authproxy.WithActivityTimeout(TimeSpan.FromMinutes(10));
authproxy.WithServiceActivityTimeout("reporting", TimeSpan.FromMinutes(2));
```

The service value wins over the global one. See
[Timeouts and streaming](../configuration/services.md#timeouts-and-streaming) for what a stream needs
beyond the timeout.

### Trusted proxies

Declare the peers directly in front of AuthProxy, so their `X-Forwarded-For` and `X-Forwarded-Proto`
are believed and everybody else's are not:

```csharp
authproxy
    .WithTrustedProxies("10.0.0.0/8", "203.0.113.7")
    .WithForwardLimit(2);
```

`WithTrustedProxies` takes IP addresses and CIDR ranges and accumulates across calls; an entry that
is neither is refused when the app host builds. `WithForwardLimit` is the number of hops a request
legitimately passes through, and it decides which address ends up reported as the client — see
[Trusted Proxies](../configuration/trusted-proxies.md) for how to choose it and what an untrusted
caller can do while it is unset.

---

## Signed forwarded identity

Pair each Arc backend explicitly so it can verify that identity headers were set by AuthProxy:

```csharp
authproxy
    .WithBackend("main", apiResource)
    .WithSignedForwardingTo(apiResource);
```

This is the recommended default setup, not an implicit effect of `WithBackend`. Use **Cratis.Arc 22.168.0 or a compatible newer version** with the v1 verifier. An older Arc ignores the verifier settings and can trust unsigned headers instead. Deploy an AuthProxy version that supports v1 signing before enabling pairing.

In run mode, pairing generates a fresh random 32-byte HMAC key in a secret Aspire parameter. The dashboard masks the key; it is shared by reference between AuthProxy and the backend, never logged or persisted, and changes on each AppHost run. Each backend gets its own key, so two backends cannot sign for each other. AuthProxy sends the audience, key ID and proof; the backend accepts only verified forwarded identity, with no unsigned fallback.

One call pairs a backend resource, not a service name. All `WithBackend` aliases targeting that resource share the pairing and one verifier key. At startup, aliases must also have the same normalized backend destination, audience and key ID; missing or ambiguous destinations cannot share key material. Resource-based selectable-tenant endpoints on it use the same pairing, while endpoints on unpaired resources stay unsigned. Registration order does not matter: pairing can come before or after `WithBackend` and `WithSelectionTenantResolution`.

### Publish with a provisioned key

Publish mode never generates key material. Supply a secret parameter explicitly; without one, `WithSignedForwardingTo` throws `ForwardedIdentitySigningKeyNotProvisioned` while building the AppHost:

```csharp
var apiSigningKey = builder.AddParameter("api-signing-key", secret: true);

authproxy
    .WithBackend("main", apiResource)
    .WithSignedForwardingTo(apiResource, signingKey: apiSigningKey);
```

The supplied parameter must be marked `secret: true`; a plain parameter is refused before pairing is configured. Provision that parameter through your deployment's secret store with a standard-base64-encoded, freshly generated 32-byte key. The manifest contains only the parameter reference, not a generated default or key value. Provision a distinct key for each backend audience; do not reuse OIDC, Data Protection or on-behalf keys.

### Override names and pair multiple proxies

The audience defaults to the backend resource name; the key ID defaults to the AuthProxy resource name. Override either when provisioning names must remain stable across deployments:

```csharp
authproxy.WithSignedForwardingTo(apiResource, audience: "orders-api", keyId: "primary-proxy");
edgeProxy.WithSignedForwardingTo(apiResource, audience: "orders-api", keyId: "edge-proxy");
```

Both proxies must use the same audience for that backend and distinct key IDs. Each call adds a separate verifier key slot without overwriting another proxy's key. In publish mode, pass each proxy's provisioned `signingKey` parameter too. A second pairing of the same proxy and backend is refused. Audiences must be nonblank, 1–128 printable ASCII characters; key IDs must match `[A-Za-z0-9_-]{1,64}`.

### Lens and local development

Lens identity switching sends unsigned headers, so a paired backend does not accept that switched identity. Browse through AuthProxy to use the signed-in identity, or use an unpaired backend with Arc's local-development profile for identity switching. Pairing does not enable that profile. The Cratis CLI talks to Chronicle and is unaffected.

In run mode, `WithSignedForwardingTo` explicitly selects AuthProxy's `LocalDevelopment` transport profile so local HTTP backends can receive signed requests without client certificates. This is separate from Arc's identity trust profile. Publishing emits no development-profile override: configure HTTPS backend URLs and [Backend TLS](../configuration/backend-tls.md) client credentials for deployed signed hops. HTTPS certificate validation remains enabled in both modes.

For configuration, rotation and protocol limits, see [Forwarded Identity Signing](../configuration/forwarded-identity-signing.md) and Arc's [Signed forwarded identity](https://www.cratis.io/arc/authentication/signed-forwarded-identity/) reference. Keep TLS and backend ingress restrictions in place: anyone holding an HMAC verification key can also forge proofs.

---

## Admission

Close the interactive contract, so AuthProxy answers nothing at all until a caller presents a
capability the deployment's own verifier admits:

```csharp
authproxy.WithCapabilityOnlyAdmission("https://members.example.com/admit");
```

That is the whole minimum — the verifier URL has no default, because the verifier is your service and
inventing an address for it would mean a misconfigured deployment silently calling something else.
Everything else does:

```csharp
authproxy.WithCapabilityOnlyAdmission(
    verifierUrl: "https://members.example.com/admit",
    path: "/enter",                            // default "/.cratis/admission"
    maximumLength: 512,                        // default 4096 bytes
    entryLifetime: TimeSpan.FromMinutes(30));  // default 20 minutes
```

| Parameter | Required | Description |
| ----------- | ---------- | ------------- |
| `verifierUrl` | ✓ | Absolute `http`/`https` URL that decides whether a presented capability admits. |
| `path` | – | The one path a capability may be presented on. |
| `maximumLength` | – | The largest capability, in bytes, AuthProxy will read. |
| `entryLifetime` | – | How long an admitted browser stays admitted. |

Do not shorten `entryLifetime` below fifteen minutes: ASP.NET Core allows that long at the identity
provider, so a shorter entry expires while the handshake is still live and the caller comes back to a
`404` with nothing anywhere to diagnose it from.

It cannot be combined with `WithInvite` — AuthProxy refuses the combination at startup rather than
silently ordering two capability mechanisms. Without this call nothing changes: the default mode is
`Public`, which is how every release before it behaved.

See [Admission](../configuration/admission.md) for the verifier request/response contract, what an
operator should expect to observe, and the `/.cratis/token` caveat for machine clients.

---

## Authentication

### OIDC providers

```csharp
authproxy.WithOidcProvider(
    name: "Contoso AD",
    type: OidcProviderType.Microsoft,
    authority: "https://login.microsoftonline.com/<tenant-id>/v2.0",
    clientId: "<client-id>",
    clientSecret: "<client-secret>",
    scopes: ["api://my-api/.default"]);
```

Call `WithOidcProvider` once per provider. Multiple calls produce a provider-selection page.

The `OidcProviderType` enum contains well-known provider brands:

| Value | Description |
| ------- | ------------- |
| `Custom` | Generic / unknown provider. |
| `Microsoft` | Microsoft Identity Platform (Azure AD / Entra ID). |
| `Google` | Google Identity. |
| `GitHub` | GitHub OAuth / OIDC. |
| `Apple` | Apple Sign-In. |

### OAuth 2.0 (non-OIDC) providers

For providers that do not expose an OIDC discovery document, use `WithOAuthProvider`:

```csharp
authproxy.WithOAuthProvider(
    name: "GitHub",
    type: OidcProviderType.GitHub,
    authorizationEndpoint: "https://github.com/login/oauth/authorize",
    tokenEndpoint: "https://github.com/login/oauth/access_token",
    userInformationEndpoint: "https://api.github.com/user",
    clientId: "<client-id>",
    clientSecret: "<client-secret>",
    scopes: ["user:email"],
    claimMappings: new Dictionary<string, string>
    {
        ["sub"] = "id",
        ["name"] = "login",
        ["email"] = "email"
    },
    authorizationParameters: new Dictionary<string, string>
    {
        ["prompt"] = "select_account"
    });
```

`authorizationParameters` adds provider-specific, static values to every authorization request without changing
the endpoint URL. AuthProxy rejects parameters owned by the OAuth handler, including `state`, `redirect_uri`,
`client_id`, `scope`, `response_type`, and PKCE parameters, so configured values cannot replace correlation or
callback data.

For invitation acceptance, also configure the OAuth provider's `VerifiedEmailEndpoint` as
`https://api.github.com/user/emails` through AuthProxy configuration. The `user:email` scope shown above lets
AuthProxy establish exactly one primary verified address instead of trusting the nullable address on `/user`.

See [Authentication](../configuration/authentication.md) for the full configuration reference.

For an invite system that creates or links accounts, enable signed two-stage attestations after calling
`WithInvite`:

```csharp
authproxy.WithSignedInvitationAttestations(
    stageUrl: "https://lobby.example.com/_invite/stage",
    issuer: "https://auth.example.com",
    audience: "ada-lobby",
    keyId: "invite-2026-08",
    privateKeyPem: invitationSigningKey);
```

Load `invitationSigningKey` from a secret provider and configure the invitation authority with only the matching
public key. Signed attestations also name the invited recipient — call
[`WithInviteEmailBinding`](#binding-an-invitation-to-the-invited-email) with a non-empty claim and pass a
`tenantClaim` to `WithInvite`, or AuthProxy fails options validation at startup. See
[Invitation to Organization](../configuration/lobby/invitation-to-organization.md) for the claims,
two calls, verification rules, and rotation sequence.

---

## Tenant resolution

Add one or more resolution strategies. They run in order until a tenant is matched:

| Method | Strategy |
| -------- | ---------- |
| `WithHostTenantResolution()` | Matches the request host against configured tenant domains. |
| `WithSubHostTenantResolution()` | Derives the tenant from the first subdomain (e.g. `acme.example.com` → `acme`). |
| `WithClaimTenantResolution(claimType?)` | Reads a claim from the authenticated user. |
| `WithRouteTenantResolution(pattern)` | Extracts a source identifier from the request path by regex. |
| `WithSpecifiedTenantResolution(tenantId)` | Pins all requests to one fixed tenant (single-tenant deployments). |
| `WithDefaultTenantResolution(tenantId)` | Fallback when no other strategy resolves a tenant. |
| `WithSelectionTenantResolution()` | Reads the tenant from the cookie set by the tenant-selection page. |

```csharp
authproxy
    .WithSubHostTenantResolution()
    .WithDefaultTenantResolution("lobby");
```

See [Tenancy](../configuration/tenancy.md) for detailed strategy documentation.

### Tenant verification

After resolution, AuthProxy can confirm the tenant exists by calling your back-end.  You can
pass a raw URL template or reference an Aspire service resource directly:

```csharp
// Raw URL template
authproxy.WithTenantVerification("https://platform.example.com/api/tenants/{tenantId}");

// Aspire resource reference — endpoint is resolved automatically
authproxy.WithTenantVerification(platformApi, "/api/tenants/{tenantId}");
```

AuthProxy issues a `GET` to the resolved URL. A `200` response lets the request proceed; `404` or
any error serves the `tenant-not-found.html` page.

---

## Tenant selection

When users can be members of more than one tenant, the `Selection` strategy presents a
tenant-selection page after login.  You can pass a raw URL or reference an Aspire service resource:

```csharp
// Raw URL
authproxy.WithSelectionTenantResolution(
    tenantsEndpoint: "https://platform.example.com/api/tenants/selectable");

// Aspire resource reference — endpoint is resolved automatically
authproxy.WithSelectionTenantResolution(platformApi, "/api/tenants/selectable");
```

The resource overload is signed automatically when its resource is paired with `WithSignedForwardingTo`; the URL overload is not, so configure its `ForwardedIdentity` options explicitly.

AuthProxy calls the endpoint after login and, if more than one tenant is returned, serves the
built-in `select-tenant.html` page.  If only one tenant is returned the selection page is
skipped and the user is redirected immediately.

The endpoint must return a JSON array of `{ "id": "...", "name": "..." }` objects.

See [Tenant Selection Page](../configuration/tenant-selection.md) for details on building a
custom selection page and the full flow.

---

## Rehearsals

Rehearsal selection is closed by default. `WithRehearsalSelection` opens the operator lock and names the service that
confirms a selection; that service must be signed with the HMAC forwarded-identity proof. `WithRehearsalClient` runs a
machine client in one rehearsal:

```csharp
authproxy
    .WithRehearsalSelection("portal")
    .WithRehearsalClient("nightly-import", "Staging");
```

See [Rehearsals](../configuration/rehearsals.md) for the selection flow, overrides and the proof.

---

## Invites, registration and lobby

### Core invite configuration

Configure the invite system with the RSA public key and exchange endpoint.  You can pass a raw URL
or reference an Aspire service resource for the exchange endpoint:

```csharp
// Raw URL
authproxy.WithInvite(
    publicKeyPem: File.ReadAllText("invite-public-key.pem"),
    exchangeUrl: "https://studio.example.com/internal/invites/exchange",
    issuer: "https://studio.example.com",
    audience: "authproxy",
    tenantClaim: "tenant_id",
    subjectAlreadyExistsUrl: "https://app.example.com/errors/account-already-exists");

// Aspire resource reference — exchange endpoint URL is resolved automatically
authproxy.WithInvite(
    publicKeyPem: File.ReadAllText("invite-public-key.pem"),
    exchangeServiceResource: studioApi,
    exchangeRoute: "/internal/invites/exchange",
    issuer: "https://studio.example.com",
    tenantClaim: "tenant_id");
```

| Parameter | Required | Description |
| ----------- | ---------- | ------------- |
| `publicKeyPem` | ✓ | PEM-encoded RSA public key to verify invite token signatures. |
| `exchangeUrl` | ✓ | Endpoint called after login to exchange the invite token. |
| `issuer` | – | Expected `iss` claim. Omit to skip issuer validation. |
| `audience` | – | Expected `aud` claim. Omit to skip audience validation. |
| `tenantClaim` | – | Claim that carries the tenant ID used in the matching-tenant comparison. |
| `subjectAlreadyExistsUrl` | – | Redirect URL when the exchange endpoint returns HTTP 409. Omit to serve the built-in page. |

`MatchingTenantInvitationDestination` defaults to `InvitationCompletionDestination.ReturnUrl`, preserving the
existing direct-to-service flow for matching-tenant invitations. For platform-level invitations that must continue
through Lobby setup even when the tenant claim matches the resolved tenant, compose this after either `WithInvite`
overload:

```csharp
authproxy.WithMatchingTenantInvitationDestination(InvitationCompletionDestination.Lobby);
```

The method writes `Cratis__AuthProxy__Invite__MatchingTenantInvitationDestination`. It changes only the redirect
after a successful completion; staging, completion, tenant matching, recipient binding, attestations, transactions,
cookies, and sessions are unchanged.

### Binding an invitation to the invited email

By default an invite is a single-use bearer link: any subject who signs in holding it can redeem it, with any
account, until it has been used, revoked or has expired. The invited address and the account's address are
independent. To bind it to the address it was issued to, name the claim in the invite token that carries that
address and require verification:

```csharp
authproxy.WithInviteEmailBinding("invited_email", requireVerifiedEmail: true);
```

Compose this after either `WithInvite` overload. The signed protocol needs the claim named even without
`requireVerifiedEmail`; `requireVerifiedEmail: true` writes `Cratis__AuthProxy__Invite__RequireVerifiedEmail`.
AuthProxy then compares that claim against the email evidence
the identity provider supplied for the signed-in session, before the second-stage exchange runs. When the
provider offers no usable address, the invite is rejected with `invitation-email-unavailable.html`; when the
address differs from the invited one — or the provider explicitly reports `email_verified=false` — with
`invitation-email-mismatch.html`.

Without `requireVerifiedEmail` no recipient binding is enforced; omitting the call, or passing an empty claim,
writes nothing.

### Claim forwarding

To propagate invite-token claims into the principal sent to `/.cratis/me` endpoints, call
`WithInviteClaimForwarding` once per claim:

```csharp
authproxy
    .WithInviteClaimForwarding("organization_id", toClaimType: "organization")
    .WithInviteClaimForwarding("invited_by");
```

When `toClaimType` is omitted the original claim type is preserved.

### Lobby

The lobby is the service users are redirected to when no tenant can be resolved — typically
an onboarding application.  At minimum, configure the lobby frontend:

```csharp
authproxy
    .WithLobbyFrontend(lobbyResource)
    .WithLobbyBackend(lobbyApiResource);   // optional
```

`WithLobbyFrontend` and `WithLobbyBackend` both accept an optional `endpointName` parameter
(defaults to `"http"`).

### Registration

To send users through the AuthProxy registration bootstrap flow, configure a lobby registration URL:

```csharp
authproxy.WithLobbyRegistration(lobbyResource, "/register");

// or use a raw URL
authproxy.WithLobbyRegistration("https://lobby.example.com/register");
```

This sets `Cratis:AuthProxy:Invite:Lobby:Registration:BaseUrl`. Users who visit `/register`
authenticate through AuthProxy and are then redirected to that registration URL.

See [Lobby](../configuration/lobby/index.md) for the onboarding flow walkthroughs.

## One proxy, several hosts

Give each service its own hosts or path prefix, and share one sign-in across them:

```csharp
authproxy
    .WithHosts("console", "console.example.com")
    .WithHosts("operations", "operations.example.com")
    .WithPathPrefix("reporting", "/reporting", stripPathPrefix: true)
    .WithSessionCookieDomain(".example.com")
    .WithSignInCallbackHost("auth.example.com");
```

`WithHosts` appends when called more than once for a service. `WithSessionCookieDomain` shares the session
cookie with every host under the domain, `WithSessionCookieName` renames it, and `WithSignInCallbackHost` runs
every sign-in handshake on one host, which requires the cookie domain. None of them changes anything until you call it.
See [One proxy, several hosts](../configuration/one-proxy-several-hosts.md) for the whole setup and what AuthProxy refuses to start with.
