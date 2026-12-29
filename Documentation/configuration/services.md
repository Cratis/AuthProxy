---
title: "Services"
description: "Configure the services AuthProxy routes to with YARP, each with a backend, a frontend or both, plus routing, hosts and path prefixes."
---

# Services

AuthProxy routes requests to one or more **services** using [YARP](https://microsoft.github.io/reverse-proxy/).
Each service may expose a **backend** (API), a **frontend** (SPA / static assets), or both.

See [Backend TLS](backend-tls.md) to configure backend client certificates, private CA trust and live rotation. Enable `Cratis:AuthProxy:BackendTls:RequireTlsOnIdentityHops` to require HTTPS for unsigned services too. Both frontend and backend proxy targets carry identity/tenant headers, so both URLs must use HTTPS when this setting or forwarded-identity signing is enabled. Callback, verifier and notifier destinations are checked too; only loopback HTTP targets are permitted under the explicit `LocalDevelopment` profile. Signed hops additionally require a client certificate outside that profile.

The setting defaults to `false` for compatibility in this minor release: unsigned services retain their existing behavior while it is off. A future major will enable it by default. Before opting in, provision HTTPS endpoints and update all identity-bearing URLs; follow the [deployment checklist](backend-tls.md#enable-for-an-existing-deployment). In Aspire, select HTTPS endpoints explicitly and call `WithRequiredTlsOnIdentityHops()`.

---

## Configuration

Services are configured under `Cratis:AuthProxy:Services`, keyed by a friendly name:

```json
{
  "Cratis": {
    "Services": {
      "portal": {
        "Backend": { "BaseUrl": "http://portal-api:8080/" },
        "Frontend": { "BaseUrl": "http://portal-web:3000/" },
        "ResolveIdentityDetails": true,
        "AnonymousPaths": [ "/welcome", "/api/webhooks/payments" ],
        "ClientCredentials": {
          "RoutePrefix": "/api",
          "VerificationPath": "/.cratis/client-credentials/verify",
          "RefreshTokenFamilyLifetime": "30.00:00:00"
        }
      },
      "catalog": {
        "Backend": { "BaseUrl": "http://catalog-api:8080/" }
      }
    }
  }
}
```

### ServiceConfig properties

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `Backend` | `ServiceEndpointConfig` | `null` | API backend endpoint. |
| `ForwardedIdentity` | `ForwardedIdentitySigning` | `null` | Opt-in Arc v1 signing for this service's proxy, bearer-route and identity-details flows. Requires `Audience`, `KeyId` and a secret-provider `SecretBase64`. Does not sign tenant-list calls. See [Forwarded identity signing](forwarded-identity-signing.md). |
| `Frontend` | `ServiceEndpointConfig` | `null` | SPA / static-asset frontend endpoint. |
| `Hosts` | `string[]` | `[]` | Host names (with an optional port) that route to this service. See [Routing by host or path prefix](#routing-by-host-or-path-prefix). |
| `PathPrefix` | `string` | `""` | Path prefix that routes to this service, for example `/reporting`. See [Routing by host or path prefix](#routing-by-host-or-path-prefix). |
| `StripPathPrefix` | `bool` | `false` | Remove `PathPrefix` from the forwarded path and send it in `X-Forwarded-Prefix`. |
| `Tenantless` | `bool` | `false` | Serves this service to a signed-in person who has no organization yet, such as a lobby under `/lobby`. See [Serving people without an organization](#serving-people-without-an-organization). |
| `Default` | `bool` | `false` | Keeps the plain catch-all routes on this service although other services are configured. At most one service sets it, and it declares neither `Hosts` nor a `PathPrefix`. See [gRPC services](grpc-services.md#keeping-the-application-the-default). |
| `ResolveIdentityDetails` | `bool?` | `true` when Backend is set | Whether to call `/.cratis/me` on this service **at all**. See [Identity enrichment](#identity-enrichment). |
| `IdentityVerification` | `Required` \| `BestEffort` | `Required` | What that call's answer **means**. `Required` fails closed; `BestEffort` is the explicit opt-in for an endpoint that only enriches. See [Identity enrichment](#identity-enrichment). |
| `IdentityVerificationTimeout` | `TimeSpan` | `00:00:10` under `Required` (the default), unbounded under `BestEffort` | How long to wait for the answer. Zero or negative leaves the wait unbounded. See [Two settings, two questions](#two-settings-two-questions). |
| `RoleAuthorities` | `RoleAuthorityConfig[]` | `[]` | Endpoints asked, in order and after the service's own `/.cratis/me`, which roles the caller has for this service. See [Role authorities](#role-authorities). |
| `TrustServiceRoles` | `bool` | `false` | Forward the `roles` this service's own `/.cratis/me` answers back to this service. See [Trusting a service's own roles](#trusting-a-services-own-roles). |
| `ActivityTimeout` | `TimeSpan` | The root `ActivityTimeout`, then `00:05:00` | How long a request proxied to this service may sit idle before AuthProxy cancels it. See [Timeouts and streaming](#timeouts-and-streaming). |
| `AnonymousPaths` | `string[]` | `[]` | Path prefixes on this service served to unauthenticated callers. See [Anonymous paths](#anonymous-paths). |
| `PassCallerAuthorizationPaths` | `string[]` | `[]` | Anonymous paths that forward the caller's `Authorization` header unchanged. Each must also be in `AnonymousPaths`. See [Passing the caller's Authorization header](#passing-the-callers-authorization-header). |
| `ForwardedPaths` | `ForwardingPathRuleConfig[]` | `[]` | Service-relative paths and methods that may be forwarded. Empty permits anything not denied. See [Forwarded and denied paths](#forwarded-and-denied-paths). |
| `DeniedPaths` | `ForwardingPathRuleConfig[]` | `[]` | Service-relative paths and methods never forwarded, even when an allow rule matches. See [Forwarded and denied paths](#forwarded-and-denied-paths). |
| `ClientCredentials` | `ServiceClientCredentialsConfig` | `null` | Enables back-channel client-credentials verification and token minting for this service. |
| `BearerRoutes` | `BearerRouteConfig[]` | `[]` | Path prefixes authenticated by an access token from an external authorization server instead of a browser session. See [Bearer routes](#bearer-routes). |
| `CallerAuthorizationHeader` | `Default` \| `Forward` \| `Strip` | `Default` | Whether the `Authorization` header a caller sent reaches this service. `Default` removes it on requests authenticated by the AuthProxy session and keeps it on requests without a session. See [Caller Authorization header](#caller-authorization-header). |
| `AccessToken` | `ServiceAccessTokenConfig` | `null` | Forwards the signed-in user's access token for this service's audience to its backend. See [Forwarding the user's access token](#forwarding-the-users-access-token). |
| `ForwardSessionContext` | `bool` | `false` | Adds the session start and the sign-in provider to the principal envelope forwarded to this service. See [Optional browser-session context](forwarded-identity-signing.md#optional-browser-session-context). |
| `FreshAuthentication` | `FreshAuthenticationRule[]` | `null` | Opt-in rules requiring a recent sign-in on this service's protected paths. See [Fresh authentication](fresh-authentication.md). |
| `FreshAuthenticationMethodOverrideUnsupported` | `bool` | `false` | Operator attestation that the backend does not honor HTTP method overrides. Required when a fresh-authentication rule lists methods. See [Fresh authentication](fresh-authentication.md#configure-a-service). |
| `Authorization` | `Authorization` | `null` | Claim requirements applied to requests routed to this service, in addition to the root requirements. See [Narrowing one service](authorization.md#narrowing-one-service). |
| `Registration` | `ServiceEndpointConfig` | `null` | Where new users are sent after the AuthProxy registration flow completes. Used by the [lobby](lobby/index.md). |
| `SignInCallback` | `SignInCallback` | `null` | Server-to-server notification when a user signs in and when a returning session makes its first request. See [Sign-in callback](sign-in-callback.md). |

### ForwardingPathRuleConfig properties

Each entry in `ForwardedPaths` or `DeniedPaths` is a literal path rule.

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `Path` | `string` | `""` (invalid) | Rooted literal path relative to the service endpoint's `BaseUrl`, after optional prefix stripping. |
| `Match` | `Prefix` \| `Exact` | `Prefix` | Match a segment prefix and its descendants, or only the exact path. Root `/` requires `Exact`. |
| `Methods` | `string[]` | `[]` | HTTP method tokens. Empty matches every method; `GET` also covers `HEAD` and extended CONNECT WebSockets. |

### ServiceEndpointConfig properties

| Property | Type | Description |
|----------|------|-------------|
| `BaseUrl` | `string` | Base URL of the endpoint (e.g. `http://my-service:8080/`). |
| `ActivityTimeout` | `TimeSpan` | Idle limit for this endpoint alone (`Backend` or `Frontend`). Overrides the service and root values. See [Timeouts and streaming](#timeouts-and-streaming). |
| `StickyRouting` | `StickyRouting` | Backend only. Opt-in pinning of each browser to one backend replica. See [Sticky routing](#sticky-routing). |
| `Protocol` | `Default` \| `Http2` | The HTTP version requests are forwarded with. `Http2` demands HTTP/2 also over plain HTTP, which a gRPC backend needs. See [gRPC services](grpc-services.md#forwarding-over-http2). |

### ServiceClientCredentialsConfig properties

| Property | Type | Description |
|----------|------|-------------|
| `RoutePrefix` | `string` | Route prefix that AuthProxy-issued bearer tokens are allowed to access (for example `/api`). |
| `VerificationPath` | `string` | Internal verification endpoint. Relative values are resolved against `Backend.BaseUrl`; absolute values are used as-is. |
| `RefreshTokenFamilyLifetime` | `TimeSpan` | How long a chain of refreshed tokens can be used, counted from the original `client_credentials` grant. Refreshing never extends it. Must be greater than zero. Defaults to `30.00:00:00` (30 days). |

---

## Serving people without an organization

A person who signed in but belongs to no organization yet is refused everywhere that needs a tenant, with the
`no-organization` page. A service that has to serve exactly that person - the lobby where an invited person sets up their
account before joining - sets `Tenantless`:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "application": { "Backend": { "BaseUrl": "http://app:8080/" }, "Default": true },
        "lobby": {
          "Backend": { "BaseUrl": "http://ante:8080/" },
          "Frontend": { "BaseUrl": "http://ante:8080/" },
          "PathPrefix": "/lobby",
          "Tenantless": true
        }
      }
    }
  }
}
```

A request routed to a tenantless service still needs a session, and the service gets the caller's identity headers. It
resolves no tenant, is never sent to tenant selection or refused for having none, and forwards no `Tenant-ID`, even when the
person has chosen an organization. The service is never asked `/.cratis/me`, because identity details are resolved per
tenant. It must be reached through its own `Hosts` or `PathPrefix` and must not be the `Default` service, so a tenantless
request cannot reach the application's routes; AuthProxy refuses to start otherwise.

## Routing

### Single service

When only one service is configured, and it declares neither `Hosts` nor a `PathPrefix`, AuthProxy adds a
plain catch-all route so the service is reachable without any special routing header or query parameter.

- `/{**path}` → frontend
- `/api/{**path}` → backend

### Multiple services

With more than one service, a request reaches a service when the service declares the request's host or
path prefix (see below), or when the client names the service with one of:

| Mechanism | Example |
|-----------|---------|
| `x-cratis-microservice` request header | `x-cratis-microservice: portal` |
| `x-cratis-microservice` query parameter | `?x-cratis-microservice=portal` |
| `service` query parameter (legacy alias) | `?service=portal` |

`x-cratis-microservice` is the header an Arc frontend sends for HTTP requests when it sets a microservice.
The `Service-ID` header earlier releases used is still accepted inbound and means the same thing;
`x-cratis-microservice` wins when both are sent. A header naming an unknown service does not match a route,
so a matching query parameter can still select the target and its authorization requirements.
Within each backend/frontend route category, queries are tried after headers: a matching
`?x-cratis-microservice=` wins over `?service=`. An unknown or empty canonical query value does not match,
so a valid legacy query can still select the service.

Arc's WebSocket and SSE observable connections send `?x-cratis-microservice=` by default, which AuthProxy
accepts. The previous `Globals.microserviceWSQueryArgument = 'service';` override is no longer required;
clients using it remain compatible.
The selected identifier is forwarded under both header names, including when selected by either query alias.
Forwarding `Service-ID` is deprecated and will be removed in a future major release; move backends to
`x-cratis-microservice`.

Routes are matched case-insensitively. Within a service, `/api/...` goes to the backend and everything else
goes to the frontend. With host routing, path-prefix routing or the unrestricted single-service catch-all,
a service with only a backend receives every path within that route. Header and query selection of a
backend-only service only match `/api/...`.

### Routing by host or path prefix

A browser cannot put a header on a top-level navigation, and adding `?service=` to every URL (assets, deep
links, bookmarks) is impractical. To put several applications behind one AuthProxy, and so behind one
sign-in, give each service a host, a path prefix, or both:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "portal": {
          "Hosts": [ "portal.example.com" ],
          "Frontend": { "BaseUrl": "http://portal-web:3000/" },
          "Backend": { "BaseUrl": "http://portal-api:8080/" }
        },
        "reporting": {
          "PathPrefix": "/reporting",
          "StripPathPrefix": true,
          "Frontend": { "BaseUrl": "http://reporting-web:3000/" },
          "Backend": { "BaseUrl": "http://reporting-api:8080/" },
          "ClientCredentials": { "RoutePrefix": "/reporting/api" }
        }
      }
    }
  }
}
```

Here `https://portal.example.com/orders` goes to the portal frontend, `https://portal.example.com/api/orders` to
the portal backend, `https://portal.example.com/reporting/api/sales` to the reporting backend as `/api/sales`,
and `https://any-host/reporting/dashboard` to the reporting frontend as `/dashboard`.

#### Precedence

When more than one rule could match a request, the first one in this list wins:

1. [Anonymous paths](#anonymous-paths).
2. A `PathPrefix` on one of the service's `Hosts`.
3. A `PathPrefix` on a service without `Hosts`, which matches on every host.
4. The `x-cratis-microservice` header (or legacy `Service-ID`), then a matching `x-cratis-microservice` query parameter, then legacy `service`.
5. `Hosts` on a service without a `PathPrefix`.
6. The single-service catch-all routes.

A path prefix claims its part of the URL, so it wins over a header or query parameter naming another
service. Within step 4, matching `/api/...` backend routes take precedence over frontend routes, even
when the frontend has the preferred selector. A host is only a default for the requests on it: a frontend served from `portal.example.com` can
still call another service's backend by naming it in `x-cratis-microservice`, as Arc frontends do.

The service a request is routed to is also the service whose [authorization requirements](authorization.md)
apply to it, and the only service whose [client-credentials](#client-credentials) tokens it accepts. The
checks use the selected proxy route, so a host or prefix cannot be used to reach a service without
meeting its requirements. Client-credentials `RoutePrefix` must include the external path prefix; see
[Client credentials](#client-credentials).

#### Ambiguous matches fail at startup

AuthProxy refuses to start, and names the services involved, when:

- two services without a `PathPrefix` declare the same host (`example.com` without a port overlaps every
  `example.com:port`);
- two services declare equal or nested path prefixes (`/reports` and `/reports/archive`) on the same hosts, or
  both on every host;
- a `Hosts` entry is not a host name with an optional numeric port. URLs, paths, IPv6 literals and wildcards
  (`*.example.com`) are refused;
- a `PathPrefix` is not a rooted path of literal segments, is `/api` or below it, or covers a path AuthProxy
  reserves for itself (`/.cratis`, `/_pages`, `/invite`, `/register`, `/signin-*`);
- a service declares `Hosts` or a `PathPrefix` but has no `Backend` or `Frontend`, or sets `StripPathPrefix`
  without a `PathPrefix`.

A prefix on some hosts and a prefix on every host may overlap. The host-specific one wins on its hosts.

#### Keeping or stripping the prefix

By default the service receives the path as requested, `/reporting/api/sales`, and serves itself under the
prefix. In ASP.NET Core that is `app.UsePathBase("/reporting")`, and a single-page frontend builds with the
same base path.

With `StripPathPrefix` the prefix is removed: the service receives `/api/sales`, and AuthProxy sends the
removed prefix in `X-Forwarded-Prefix`. A backend that honors forwarded headers restores the removed prefix
as its path base, so links and redirects it generates still point under `/reporting`. An `X-Forwarded-Prefix`
sent by a proxy in front of AuthProxy is replaced, not combined. [Anonymous paths](#anonymous-paths) below a stripped prefix are
stripped too. Declare them with the full path, for example `/reporting/public`.

AuthProxy's own endpoints (`/.cratis/login`, `/.cratis/select-provider`, `/.cratis/logout` and the other
`/.cratis/*` paths it answers itself) stay at the root on every host. A frontend served under a prefix calls
them at the root. `/reporting/.cratis/me` is forwarded to the reporting service like any other path under
its prefix.

WebSocket upgrades and server-sent events follow the same routes as any other request.

#### Several hosts, one sign-in

A host routes a request; it does not isolate one service from another. A service-selection header or
either query alias still beats the host, so a frontend served from one host can call another service's backend by
naming it, and that service's [authorization requirements](authorization.md) apply to the call. Its response is
readable by scripts on the first host, and `SameSite=Lax` does not separate sibling subdomains. Do not put
applications that must not read each other's data behind one AuthProxy.

To make the hosts share one session, set `Session:CookieDomain`, and to run every sign-in handshake on one
host, `SignIn:CallbackHost`. See [One proxy, several hosts](one-proxy-several-hosts.md). From Aspire, declare the routes
with `WithHosts` and `WithPathPrefix`:

```csharp
authProxy
    .WithHosts("portal", "portal.example.com")
    .WithPathPrefix("reporting", "/reporting", stripPathPrefix: true);
```


---

## Timeouts and streaming

Everything AuthProxy forwards — a plain request, a WebSocket session, a Server-Sent Events (SSE) stream —
is subject to one limit, the **activity timeout**: the longest a proxied request may sit idle, with no bytes
moving in either direction, before AuthProxy cancels it. The clock restarts whenever data is read or
written, so it is an idle limit, not a cap on how long a connection may live. The default is five minutes.

Set it in three places. The most specific one that is set wins:

| Setting | Applies to |
|---------|------------|
| `Cratis:AuthProxy:Services:<name>:<Backend or Frontend>:ActivityTimeout` | That endpoint only. |
| `Cratis:AuthProxy:Services:<name>:ActivityTimeout` | Both endpoints of that service. |
| `Cratis:AuthProxy:ActivityTimeout` | Every endpoint that states nothing narrower. |

```json
{
  "Cratis": {
    "AuthProxy": {
      "ActivityTimeout": "00:10:00",
      "Services": {
        "portal": {
          "Backend": { "BaseUrl": "http://portal-api:8080/", "ActivityTimeout": "01:00:00" },
          "Frontend": { "BaseUrl": "http://portal-web:3000/" }
        },
        "reporting": {
          "Backend": { "BaseUrl": "http://reporting-api:8080/" },
          "ActivityTimeout": "00:02:00"
        }
      }
    }
  }
}
```

Here `portal`'s backend allows an hour of silence, its frontend and anything not listed allow ten minutes,
and `reporting` allows two. As environment variables the root value is `Cratis__AuthProxy__ActivityTimeout`
and a service's is `Cratis__AuthProxy__Services__portal__ActivityTimeout`.

A value must be at least one millisecond and at most 2,147,483,647 milliseconds (about 24 days).
AuthProxy refuses to start when a value is outside this range, and the message names the setting.
`Registration` is not a proxied endpoint: setting `Registration:ActivityTimeout` also prevents startup.
Remove that setting and configure the service's `Backend` or `Frontend` activity timeout instead.
`Invite:Lobby` does not create proxy clusters: setting `ActivityTimeout` on the lobby itself or its
`Backend`, `Frontend` or `Registration` endpoints also prevents startup with a message naming the setting.
Remove those settings and configure the proxied service under `Services` instead.
A change to the configuration file is applied to new requests without a restart.

From Aspire:

```csharp
authproxy.WithActivityTimeout(TimeSpan.FromMinutes(10));
authproxy.WithServiceActivityTimeout("reporting", TimeSpan.FromMinutes(2));
```

### WebSocket and Server-Sent Events

AuthProxy forwards a WebSocket upgrade or an SSE response to the service as-is and does not buffer, compress
or rewrite the stream, so each message reaches the client as soon as the service writes and flushes it. What
to know:

- **A quiet stream is cut.** If the service sends nothing for longer than the activity timeout, and the
  client sends nothing either, AuthProxy cancels the request and the client sees the connection drop. For a
  live-update feature such as an observable query, either send a heartbeat (an SSE comment line such as
  `: ping`, or a WebSocket ping) more often than the timeout, or raise the timeout above the longest silence
  you expect. A heartbeat at a third to a half of the timeout leaves room for one lost beat.
- **A stream is authorized when it opens.** The session cookie and any access policy are evaluated on the
  upgrade or SSE request, and the identity headers are attached to it. Nothing is re-checked while the
  stream stays open, so a user whose access is revoked keeps a connection that is already open until it
  closes. Keep streams bounded, or have the service close them periodically, if that window matters.
- **Whatever sits in front of AuthProxy has its own idle limit.** A load balancer, gateway or hosting
  platform in front of AuthProxy applies its own timeout, and the shortest limit on the path wins. Raising
  the AuthProxy value alone does not help if the platform cuts the connection first, so align the two, or
  rely on heartbeats that are more frequent than both.
- **The same applies behind AuthProxy.** A service or sidecar between AuthProxy and the application may
  have an idle limit of its own.
- **Reconnect on the client.** Browsers reconnect an `EventSource` on their own; a WebSocket client needs
  its own reconnect logic. A dropped stream is the normal way an idle one ends.

---

## Sticky routing

Sticky routing pins each browser to one replica of a service's backend. Use it when the backend keeps per-replica caches and a user's requests should keep landing on the replica that holds their cache. It is off by default; a service without it is proxied exactly as before.

### Enable it

The replicas must be individually reachable by DNS. On Kubernetes that means a headless Service (`clusterIP: None`) with the same selector as the normal Service:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: core-headless
spec:
  clusterIP: None
  selector:
    app: core
  ports:
    - port: 8080
```

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "core": {
          "Backend": {
            "BaseUrl": "http://core:8080/",
            "StickyRouting": {
              "Enabled": true,
              "ReplicaHost": "core-headless",
              "RefreshInterval": "00:00:15"
            }
          }
        }
      }
    }
  }
}
```

As environment variables: `Cratis__AuthProxy__Services__core__Backend__StickyRouting__Enabled=true`, plus `...__ReplicaHost` and `...__RefreshInterval`.

| Property | Default | Description |
|----------|---------|-------------|
| `Enabled` | `false` | Turns sticky routing on for this backend. |
| `ReplicaHost` | host of `BaseUrl` | DNS name that resolves to the replicas. Must be a DNS host name: no scheme, port, path or IP address. |
| `RefreshInterval` | `00:00:15` | How often the replicas are discovered again. Between one second and one hour. |

### What is pinned

Only requests to the service's backend are pinned. Identity calls such as `/.cratis/me` and client-credentials verification still go to `BaseUrl`.

With a signed forwarded identity, a tenant list under the backend's `BaseUrl` may still reuse the service's key, because AuthProxy calls it at that URL. Two services that share one sticky backend may not share a key.

AuthProxy sets a per-service cookie named `.cratis-affinity-<service>` (service key in lower case). It is host-only, `HttpOnly`, `SameSite=Lax` and `Secure` when the request is HTTPS. Its value is data-protected, names a replica by an opaque id and contains no address or identity. AuthProxy removes it before forwarding, so the backend never sees it.

If several AuthProxy replicas run without a shared Data Protection key ring, one replica cannot read the cookie another set. The user is then re-pinned. Nothing fails, but stickiness is lost, so share the key ring.

### Discovery, fallback and refresh

AuthProxy resolves `ReplicaHost` and publishes each address as its own destination. It resolves again every `RefreshInterval`, so rollouts are followed. After a pinned replica leaves discovery and the snapshot refreshes, a request carrying its old affinity cookie goes to a remaining replica and receives a replacement cookie. A transport failure can still fail the current request; it is not immediately retried on another replica. Passive health checks use observed transport failures to take unhealthy replicas out of normal rotation when healthy alternatives exist.

- If DNS fails, the last known replicas are kept, as long as the service configuration is unchanged.
- If DNS answers with no usable address, or fails and nothing is known, AuthProxy falls back to `BaseUrl`.
- After a failure or an empty answer, the next attempt is made after at most five seconds.

### Address filtering

Loopback, link-local (including the `169.254.169.254` and `fd00:ec2::254` metadata addresses, also in IPv4-mapped form), unspecified, multicast and reserved addresses are dropped. At most 64 replicas are used.

### Host and TLS

Requests to a replica keep the `Host` header of the configured `BaseUrl`. For HTTPS backends that host drives SNI and certificate validation, so the backend certificate must be valid for the `BaseUrl` host. A spoofed DNS answer fails TLS. For HTTP backends, trust in cluster DNS is the same as for resolving `BaseUrl` today.

### Access tokens

Forwarding the user's access token keeps working: every replica carries the same destination binding as `BaseUrl`.

### Not a security boundary

Stickiness is a hint for caches. Backends must still scope what they serve by user and tenant.

### Validation

Startup fails with the full configuration key when:

- `StickyRouting` is set on `Frontend`, `Registration` or `Invite:Lobby`; it only applies to `Backend`.
- `ReplicaHost` is not stated and the host of `BaseUrl` is not a DNS name, or `ReplicaHost` is not a DNS host name.
- `RefreshInterval` is outside one second to one hour.
- The service name cannot name a cookie. Use letters, digits, `.`, `_` and `-`, starting with a letter or digit.

---

## Anonymous paths

By default every path behind AuthProxy requires a session. An unauthenticated request is answered by
the provider-selection page if it is a browser navigation, or [refused with a status
code](unauthenticated-responses.md) if it is not — and anything that does reach the reverse proxy is
refused by the default authorization policy.

`AnonymousPaths` declares the paths a service genuinely serves without a session: a magic-link landing
page, a signed-token report, a public webhook receiver.

A declared path is reachable by anyone who knows the URL — AuthProxy stops demanding a login, it does not
authenticate the caller. The application remains responsible for deciding whether to trust the request.

Two how-to guides cover the cases in detail: [Public application surfaces](public-surfaces.md) for a page
or API a person reaches without an account, and [Receiving webhooks](webhooks.md) for a request from
another system.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "portal": {
          "Frontend": { "BaseUrl": "http://portal-web:3000/" },
          "Backend": { "BaseUrl": "http://portal-api:8080/" },
          "AnonymousPaths": [ "/welcome", "/api/webhooks/payments" ]
        }
      }
    }
  }
}
```

From Aspire:

```csharp
authProxy.WithAnonymousPaths("portal", "/welcome", "/api/webhooks/payments");
```

### Passing the caller's Authorization header

On an anonymous path AuthProxy removes the `Authorization` header a caller sent, along with every identity and
tenant header. A backend that checks a bearer token itself on one of those paths can ask for the header to be
forwarded, one path at a time, with `PassCallerAuthorizationPaths`:

```json
"AnonymousPaths": [ "/welcome", "/api/agents" ],
"PassCallerAuthorizationPaths": [ "/api/agents" ]
```

- Each entry must also be listed in `AnonymousPaths` (same prefix, matched case-insensitively). An entry that is
  not, is not a valid path, or is combined with `CallerAuthorizationHeader` set to `Strip`, stops AuthProxy at startup.
- The header is forwarded exactly as the caller sent it. AuthProxy does not validate it and derives no user or
  tenant from it. The backend validates the token.
- Every identity, tenant, actor, on-behalf and signature header is still removed, including copies the caller sent.
- Paths that are not listed keep removing the header. The paths that forward it are written to the startup log.

### Matching

Each entry is a **path prefix**, matched case-insensitively on segment boundaries — the same semantics
as the built-in invite, registration and authentication-UI paths.

| Declared | Matches | Does not match |
|----------|---------|----------------|
| `/welcome` | `/welcome`, `/welcome/`, `/WELCOME`, `/welcome/abc/def` | `/welcomex`, `/app/welcome` |
| `/api/webhooks/payments` | `/api/webhooks/payments/...` | `/api/webhooks`, `/api/webhooks/invoices` |

Because an entry covers everything below it, name the specific leaf path whenever a sibling under the
same parent is not public.

Send anonymous requests with a canonical path. A canonical path is the path exactly as sent, with no
empty segments, no `.` or `..` segments, no percent-encoded characters (including `%2F`, `%65`, and `%20`),
no non-ASCII characters, no backslashes or `;` path parameters, and no segment ending in `.`. An absolute-form
request target (`GET http://host/path`) is accepted when its path component is canonical. AuthProxy checks
both the incoming path and the path it will forward after any configured `StripPathPrefix`, even for a service
with no forwarding rules. An exact match on a stripped service prefix, with or without a trailing `/`, can
still forward to `/`. The query string is not part of the check.

`Cratis:AuthProxy:RequireCanonicalAnonymousPaths` defaults to `true`: a request that fails the check (including
when the original request target is unavailable) receives `404` locally, without trying another route or
forwarding any headers.

Set it to `false` only while clients that send non-canonical paths are being updated. AuthProxy then reports
requests that would fail the check in a warning per selected route, without refusing them on that basis.
Warnings can repeat after configuration reload. When the original request target is unavailable and the setting
is off, the request can still be forwarded, but not with the caller's `Authorization` header.

### What a valid entry looks like

An entry must be a rooted path whose segments are made only of the characters `A–Z`, `a–z`, `0–9`, `-`,
`.`, `_` and `~`. Anything else is **refused**, leaving that path authenticated.

Refusing rather than interpreting is deliberate, and every rule below is a case where a declared prefix
would otherwise have meant one thing to the reader and another to the proxy:

| Refused | Example | Why |
|---------|---------|-----|
| Blank, whitespace, or the bare `/` | `""`, `"/"`, `"///"` | An empty prefix matches *every* request and would turn the whole service anonymous — the worst outcome this feature can produce. |
| Unrooted | `welcome` | Not a path prefix. |
| An empty segment | `/a//b` | Not a legal route template. |
| A `.` or `..` segment | `/public/../admin` | Reads as scoped to `/public` while naming `/admin`. Refused rather than resolved, so a prefix always means what it spells. |
| Any character outside the permitted set | `/a{x}`, `/a*`, `/a?b`, `/a;b`, `/a:b`, `/a@b`, `/a\b` | `{`, `}` and `*` would make the router match `/aANYTHING/…` where the middlewares match only the literal. The rest are separators or delimiters to some parsers and literals to others. |
| Percent-encoding | `/public%2fadmin`, `/public/%2e%2e/admin` | A prefix whose meaning depends on encoding cannot be reasoned about — and these are the classic separator-smuggling and traversal forms. |
| Control characters or whitespace | `/a b`, `/a\tb` | Invisible differences between two entries that read identically, and the raw material of log and header injection. |
| Non-ASCII characters | `/públic` | The same path has more than one Unicode spelling (`NFC` vs `NFD`), so which one is anonymous would depend on how the configuration file was saved. |
| A path AuthProxy answers itself | `/.cratis`, `/.cratis/token`, `/_pages`, `/invite`, `/register`, `/signin-microsoft` | These do not become "more public" — they take the endpoint *away* from AuthProxy and hand it to a backend. |

A dot *inside* a segment is fine, so `/.well-known/acme-challenge` and `/public/health.json` are both
valid. AuthProxy refuses segments that are exactly `.` or `..`. A declaration with any other segment
ending in `.` is still accepted, with a startup warning. Rename such segments: with
`RequireCanonicalAnonymousPaths` on, which is the default, no canonical request path can match them.

Refused entries are reported at startup as warnings naming the entry and the reason. Their paths remain
authenticated.

`/api` chooses the endpoint the same way the authenticated routes do: a prefix under `/api` is served by
the service's `Backend`, anything else by its `Frontend`, falling back to whichever endpoint the service
actually declares. Under a service's `PathPrefix`, the same split applies relative to that prefix: an
anonymous `/reporting/api/webhook` goes to the reporting backend.

### What it does and does not change

- The request still travels through AuthProxy. Inbound `x-ms-client-principal`,
  `x-ms-client-principal-id`, `x-ms-client-principal-name` and `x-cratis-tenant-id` (and the legacy
  `Tenant-ID`) headers are stripped as they
  are for every other request, so a caller cannot assert an identity on an anonymous path.
- Anonymous routes are identity-free, including for authenticated sessions and bearer-token callers.
  Principal, tenant, on-behalf/actor, token metadata, forwarded-identity signature, and `Authorization`
  headers are removed before transport, including caller-supplied copies. Use a non-anonymous route
  when the application needs forwarded identity.
- AuthProxy's own cookies are not forwarded. `CallerAuthorizationHeader` cannot enable forwarding of
  `Authorization` on anonymous routes.
- The application remains responsible for authorizing these paths. This only stops the proxy from
  demanding a login before the application is ever reached.
- A declared prefix is claimed for the whole proxy. An anonymous caller cannot send an `x-cratis-microservice`
  header, so the path itself identifies the service — in a multi-service deployment no other service can
  serve anything under a declared prefix. If two services declare the same prefix, the first one in
  configuration order serves it; the path stays anonymous, which is what both asked for.
- A declared path is reachable for *every* caller, not only signed-out ones. Provider selection, the
  unresolved-tenant refusal and the tenant-selection page are all skipped for it, so a user who happens to
  be signed in — without having chosen a tenant — still gets the application's response rather than a
  chooser page.

---

## Forwarded and denied paths

Use `DeniedPaths` to hide application endpoints such as `/.cratis/commands`, `/.cratis/queries`,
`/openapi`, or diagnostics without removing them from the application. Use `ForwardedPaths` when you
want to expose only a small surface, such as an API or tool endpoint, rather than the whole service.
Both settings belong to each service under `Cratis:AuthProxy:Services`:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "portal": {
          "Backend": { "BaseUrl": "http://portal-api:8080/" },
          "Frontend": { "BaseUrl": "http://portal-web:3000/" },
          "DeniedPaths": [
            { "Path": "/.cratis/commands" },
            { "Path": "/.cratis/queries" },
            { "Path": "/openapi" },
            { "Path": "/diagnostics" }
          ]
        },
        "reports": {
          "PathPrefix": "/reports",
          "StripPathPrefix": true,
          "Backend": { "BaseUrl": "http://reports-api:8080/" },
          "Frontend": { "BaseUrl": "http://reports-web:3000/" },
          "AnonymousPaths": [ "/reports/api/health" ],
          "ForwardedPaths": [
            { "Path": "/api" },
            { "Path": "/", "Match": "Exact" }
          ],
          "DeniedPaths": [
            { "Path": "/api/private" }
          ]
        }
      }
    }
  }
}
```

### Matching and precedence

Rules are **case-insensitive**, and a single trailing slash does not change a match. A `Prefix` rule
matches whole path segments, not a string prefix; an `Exact` rule matches only that path.

| Rule | Matches | Does not match |
|------|---------|----------------|
| `/openapi`, `Prefix` | `/openapi`, `/OPENAPI/`, `/openapi/v1.json` | `/openapix` |
| `/api/health`, `Exact` | `/api/health`, `/API/HEALTH/` | `/api/health/details` |
| `/`, `Exact` | `/` (including an empty path after stripping) | `/index.html`, `/api` |

A matching deny rule always wins. If `ForwardedPaths` is nonempty, at least one allow rule must match
the path **and** method. If it is empty, any path not denied may be forwarded. Do not use a root prefix
to mean “everything”: `/` is valid only with `Exact`, for example to expose a frontend's index.

Case-insensitive allow rules do not change how the origin routes requests. If your frontend is
case-sensitive, `/API/x` and `/api/x` may select different resources there even though the same rule
allows both. Prefer lowercase allow entries and ensure the resources they cover are safe to expose.

### Public paths versus service-relative paths

Forwarding rules match the path **after** optional `StripPathPrefix` removal, relative to the selected
backend or frontend's `BaseUrl`. They do not include the query string or `PathBase`. `AnonymousPaths`,
in contrast, names public paths before stripping:

| Setting on a service mounted at `/reports`, with stripping enabled | Entry | Public request |
|------------------------------------------------------------------|-------|----------------|
| `AnonymousPaths` | `/reports/api/health` | `/reports/api/health` may skip sign-in |
| `ForwardedPaths` | `/api/health` | `/reports/api/health` may reach the origin as `/api/health` |
| `DeniedPaths` | `/api/private` | `/reports/api/private` must not reach the origin |

The policy belongs to the **service entry**, not the origin URL. It follows the service selected by a
host, path prefix, routing header, query selector or legacy selector. If several service entries point
to the same origin, configure the policy on **every entry** that needs the restriction.

### HTTP methods and unambiguous paths

An empty `Methods` list matches every HTTP method. Method names are case-insensitive ASCII HTTP tokens.
`GET` also covers `HEAD`; no other method is implied, so `OPTIONS` requires its own rule when you use a
method-scoped allow list. WebSockets using HTTP/2 extended CONNECT count as `GET`. The policy runs before
a WebSocket upgrade or server-sent event stream opens an upstream connection.

When either list is configured, AuthProxy refuses decoded request paths containing residual `%`,
backslash (`\`), semicolon (`;`), repeated separators (`//`), `.` or `..` segments, control characters,
any whitespace, any non-ASCII character, or `?` or `#`. Segments ending in `.` are also refused: IIS and
Windows-based origins can trim trailing dots or whitespace and serve a denied resource such as
`/private` when asked for `/private.` or `/private%20`. Refusing non-ASCII paths also prevents fullwidth
solidus (`U+FF0F`), fullwidth reverse solidus (`U+FF3C`), and Unicode case-folding ambiguities.

With either list configured, AuthProxy also refuses requests carrying any of
`X-HTTP-Method-Override`, `X-HTTP-Method`, or `X-Method-Override`, based on header presence regardless
of its value, including an empty value. These restrictions avoid a different interpretation at the
origin: some servers collapse separators, treat semicolons specially, or decode the path again.
For example, `/api/allowed/%252e%252e/other` becomes `/api/allowed/%2e%2e/other` after one decode; an
origin that decodes again could resolve it outside the allowed prefix. AuthProxy refuses the residual
percent encoding instead of relying on the origin's normalization. Kestrel may reject a malformed
request with `400` before it reaches the policy.

Configuration paths must be rooted literal paths using only ASCII letters, digits, `-`, `.`, `_`, `~`,
and `/`. No whitespace, encoding, query, fragment, wildcard, route template, empty interior segment or
dot segment is allowed, and no segment may end in a dot. The same whitespace and non-ASCII restrictions
apply to configuration entries. Invalid rules stop startup rather than silently dropping a restriction.

### Authentication, refusals and limits

The policy applies to **every forwarded request**, including declared anonymous paths, bearer routes,
and bearer resource-metadata paths. These declarations do not implicitly add allow rules. If a service's
forwarding policy refuses one of its anonymous or bearer declarations, AuthProxy logs a startup warning;
correct the conflicting configuration rather than relying on the declaration to override the policy.

Authentication and authorization still run first. A caller without a session receives today's
unauthenticated response rather than learning which authenticated paths are refused. A forwarding-policy
refusal returns the same uniform `404 Not Found` response as other uniform refusals, with
`Cache-Control: no-store`, no redirect, no authentication challenge and no `Allow` or `Set-Cookie` header.
The existing malformed bearer-path check can still return `400` before the forwarding policy runs.

This is not a filter on AuthProxy's own calls: identity enrichment through `/.cratis/me`, tenant
verification or listing, and registration calls are **not governed** by these lists. A refused
authenticated request can still trigger those existing calls; they do not carry the refused request's
path, query, method or body. Paths AuthProxy answers itself, such as `/.cratis/providers`, are also
outside this forwarding policy. An application request to an origin's `/.cratis/commands` or
`/.cratis/queries` is not an AuthProxy-owned endpoint and is subject to the rules.

Route snapshots and the live policy options are published independently during configuration reload.
A request can observe an earlier policy while the matching YARP route snapshot is being replaced.
When introducing or tightening a policy, deploy or restart AuthProxy under controlled traffic rather
than treating live reload as an atomic security cutover.

When neither list is configured on a service, forwarding behavior is unchanged.

---

## Identity enrichment

For each service with a `Backend` endpoint (and `ResolveIdentityDetails` not explicitly set to
`false`), AuthProxy calls `GET {Backend.BaseUrl}/.cratis/me` after authentication.
The response decides admission (its `isAuthorized` verdict) and supplies `details`, which AuthProxy
merges into the readable `.cratis-identity` cookie (unless `Session:EmitIdentityDetailsCookie` is `false`) so a frontend can render the signed-in user without a
round-trip. See [The two identity cookies](authentication.md#the-two-identity-cookies).

The response is **not** forwarded to backends. The `x-ms-client-principal` header is built from the
authenticated session — the identity provider's claims plus the `anonymous` and `authenticated` roles — and,
for a service with [role authorities](#role-authorities), the roles those authorities grant.
A `roles` field in the `/.cratis/me` response is ignored, so a service cannot assert roles that other
services would then trust; a service can opt in to having its own answer's roles forwarded back to itself with
[`TrustServiceRoles`](#trusting-a-services-own-roles). To gate UI on roles the application decides itself, have the frontend read the
application's own `/.cratis/me`, which AuthProxy passes through to it; Arc's identity provider does this.

What exactly your service receives — the four identity headers, the guarantee that every value is
US-ASCII, the `x-ms-client-principal-name*` sibling for names that are not, and why
`x-ms-client-principal` stays the canonical value — is described in
[Forwarded identity headers](./authentication.md#forwarded-identity-headers).

### Two settings, two questions

`ResolveIdentityDetails` decides whether the endpoint is **called**. `IdentityVerification` decides what
its answer is **worth**. They are separate because they are separate questions, and they have opposite
failure directions.

Asking a service "what else do you know about this user" is enrichment: if the service is down, the right
answer is to carry on without the extra details. Asking it "is this user allowed in at all" is
verification: if the service is down, the only safe answer is no. A single flag cannot express both, so
the mode is per service.

| Mode | Meaning | Use for |
|------|---------|---------|
| `Required` (default) | The endpoint decides. Only an explicit positive admits. | Any service that answers `/.cratis/me` with an authorization verdict. |
| `BestEffort` | The endpoint enriches. Only an explicit `403` denies. | A service that contributes display details — profile, preferences, feature flags — and that you accept being asked in vain. |

`Required` is the default for every service that has a `Backend` and has not set `ResolveIdentityDetails`
to `false`: a proxy that does not know whether its identity service is up must not assume the answer is
yes. A service that is never called — no `Backend`, or `ResolveIdentityDetails: false` — has no answer to
fail, so the setting has no effect on it.

`BestEffort` is an explicit opt-in. Under it the proxy reads no verdict out of a successful response body at
all, it takes `details` and forwards the caller, so a body saying `"isAuthorized": false` is **not** a
refusal — the caller is admitted and those details are merged. Plenty of services answer that for reasons
that are not about access at all: an account mid-onboarding, a lapsed trial, a profile the frontend renders
a banner for. Opt in only when that is what you mean. Earlier releases defaulted to `BestEffort`; see
[Upgrading](../upgrading/identity-verification-required-by-default.md) for what changed and how to keep the
old behavior.

`Required` also decides how long the call may take. See [What each outcome does](#what-each-outcome-does)
for the timeout that follows from it.

### What each outcome does

| The service… | `BestEffort` | `Required` |
|--------------|--------------|------------|
| answers `200` with an unambiguous positive verdict | forward, merge details | forward, merge details |
| answers `403` | **deny** | **deny** |
| answers `200` with a verdict of "not authorized" | forward, merge details | **deny** |
| cannot be reached (DNS, connection refused, TLS) | forward | **deny** |
| does not answer within `IdentityVerificationTimeout` | forward | **deny** |
| is still answering when the caller goes away | forward | **deny** |
| answers any other non-`2xx` (400, 401, 404, 500, 502, 503…) | forward | **deny** |
| answers `204`, or `200` with an empty or blank body | forward | **deny** |
| answers a body that will not parse as JSON | forward | **deny** |
| answers well-formed JSON carrying no verdict | forward, merge details | **deny** |
| answers `200` with contradicting verdicts | forward, merge details | **deny** |

An **unambiguous positive** is a body carrying `isAuthorized: true` as a JSON boolean, and not
contradicting it with `isAuthenticated: false`. A response that carries only details states no verdict —
which is exactly right for a service being asked only to enrich, and never enough for one being asked to
decide. Property names are matched without regard to casing; a quoted `"true"` is not a verdict.

Read the `BestEffort` column as one sentence: **`403` denies, everything else is forwarded and whatever
details arrived are merged.** That is what earlier releases did for every service, and it is why it is now an
opt-in rather than the default: it admits a caller exactly when the proxy has learned the least.

### How long the call may take

`IdentityVerificationTimeout` states the wait. Leave it unset and the mode decides, because a bound on the
wait is a property of a decision, not of enrichment:

| Mode | Unset timeout means |
|------|---------------------|
| `Required` (default) | Ten seconds. A service standing between a caller and a decision has to fail in bounded time — otherwise a service that accepts connections and then stops answering holds every authenticated request open for a minute and a half each. |
| `BestEffort` | Unbounded — the ambient 100-second HTTP client default. A slow enrichment service still gets to answer, because cutting it off would not refuse anybody, it would admit them with that service's details silently missing. |

A timeout you **do** state is honored in both modes. The wait is also bound to the caller's own request
lifetime either way, so a client that disconnects stops occupying the proxy.

Where several services take part, **every** service in `Required` mode must answer with a positive.
Requirements add together and are never widened, the same way [service claim
requirements](authorization.md) compose. A `BestEffort` service failing alongside them costs the caller
nothing but the details it would have supplied.

### On every denial

AuthProxy serves the [forbidden page](well-known-pages.md) at `403` and erases everything an earlier success left
behind: the sealed `.cratis-identity-authorization` record is cleared, the readable `.cratis-identity`
cookie is expired, and the in-memory result is evicted. Without that, the next request would present one
of them and skip the question that was just answered no.

Set `Cratis:AuthProxy:Session:TerminateOnIdentityDenial` to `true` when a denial should also end the local
AuthProxy session.
AuthProxy signs out of its authentication cookie and clears the identity, authorization, tenant, invitation,
registration, provider-selection, transient authentication, and configured additional logout cookies before
serving the same `403`. It retains capability-entry and in-progress logout state, and does not initiate logout
at the external identity provider. The default is `false`, which preserves the authenticated session exactly
as earlier releases did.

> [!IMPORTANT]
> Two of those three erasures are *requests to the browser*, not guarantees. Clearing a cookie means
> sending a `Set-Cookie` that expires it, and a non-browser caller is free to ignore it and keep presenting
> the sealed record it was issued. So what `Required` bounds is **revocation latency**, not reuse: a
> positive can be replayed for at most `IdentityRevalidationInterval` (the sealed record) or
> `IdentityResultCacheDuration` (the proxy's own cache), whichever applies, and no longer. Shorten them to
> shorten that window — or set `IdentityRevalidationInterval` to zero, which under `Required` means no
> record is sealed at all and every request is verified.

The denial is logged with a bounded reason code (`TransportFailure`, `TimedOut`, `UnsuccessfulStatusCode`,
`NoVerdict`, …) and never with the response body, which is content from a system that knows who the
caller is.

### Turning the memory off

Two settings under [`Session`](authentication.md#session-lifetime-and-re-validation) bound how long an answer is reused:

- `IdentityResultCacheDuration` (default 30 seconds) — the proxy's own in-memory cache, which collapses a
  page load's burst of requests into one round-trip per user and tenant. Set it to zero to resolve on
  every request.
- `IdentityRevalidationInterval` (default 10 minutes) — how long the sealed authorization record is
  honored. Set it to zero for no bound. Under `Required`, "no bound" means **no record is written at
  all**, so every request is verified.

Both are the window in which a user whose access has just been revoked still gets through, so shorten them
deliberately: the cost is one identity-endpoint call per request per user.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Session": {
        "IdentityResultCacheDuration": "00:00:05",
        "IdentityRevalidationInterval": "00:01:00"
      },
      "Services": {
        "portal": {
          "Backend": { "BaseUrl": "http://portal-api:8080/" },
          "IdentityVerificationTimeout": "00:00:10"
        },
        "reporting": {
          "Backend": { "BaseUrl": "http://reporting-api:8080/" },
          "IdentityVerification": "BestEffort"
        }
      }
    }
  }
}
```

`portal` states no mode, so it is `Required`; `reporting` only enriches and says so.

From Aspire, `Required` needs no call. Opt a service out explicitly:

```csharp
authProxy.WithIdentityVerification("reporting", IdentityVerificationMode.BestEffort);
authProxy.WithSessionTerminationOnIdentityDenial();
```

> **Requiring verification makes that service a single point of failure, on purpose.** While it is down,
> nothing behind the proxy is served, because nobody can confirm who is allowed in. That is the trade the
> default makes — and a backend that does not implement `/.cratis/me` with a verdict must either say
> `BestEffort` or set `ResolveIdentityDetails` to `false`.

### `Required` needs a tenant resolution

Identity is resolved per **user and tenant**, so a verdict is always a verdict about somebody in some
tenant. A deployment with no [tenant resolution](tenancy.md) configured resolves no tenant for anybody — so
there is nothing to verify against, on every request, for everyone.

AuthProxy therefore **refuses to start** when a service is `Required` — which includes a service that states no
mode, since `Required` is the default — and `TenantResolutions` is empty, and the message names the key and
the two ways out for a service that only enriches. Nothing about the alternative looks broken from the outside: the
proxy starts, people sign in, requests are forwarded, and the only thing that does not happen is the check
you asked for. A single-tenant deployment satisfies this with the `Specified` strategy:

```json
{
  "Cratis": {
    "AuthProxy": {
      "TenantResolutions": [
        { "Strategy": "Specified", "Options": { "TenantId": "00000000-0000-0000-0000-000000000000" } }
      ]
    }
  }
}
```

At request time the same principle applies: an authenticated caller whose tenant does not resolve is
**refused**, not waved through. There is one deliberate exemption — a path listed in
[`AnonymousPaths`](#anonymous-paths) is declared to be served without a session at all, so no verdict is
demanded for it and the application stays responsible for authorizing it, exactly as that setting already
says. AuthProxy's own sign-in, invite and registration surfaces are also exempt, because they are answered
by the proxy and never forwarded to a service; a signed-in caller with no organization has to be able to
reach the provider-selection page.

---

## Role authorities

A role authority is an endpoint that tells AuthProxy which roles a caller has for one service, such as the
access-control endpoint Cratis Identity serves for the product behind the service (`/.cratis/access/{product}/me`).
AuthProxy adds those roles to the roles the session already carries — the identity provider's roles, such as
GitHub organization and team roles or OpenID Connect role claims, plus `anonymous` and `authenticated` — and
forwards the union in `x-ms-client-principal` (`userRoles`) to **that service only**. Arc turns every `userRoles`
entry into a role claim, so `[Roles]` on a command or query sees them. The provider's roles are never replaced.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "main": {
          "Backend": { "BaseUrl": "http://main:8080" },
          "RoleAuthorities": [
            {
              "Name": "identity",
              "Url": "https://identity.example.com/.cratis/access/7c4d2a1e-3f60-4b8e-9b51-2f0c8d6a9e13/me",
              "IdentityVerification": "BestEffort",
              "Timeout": "00:00:05"
            }
          ]
        }
      }
    }
  }
}
```

Without `RoleAuthorities` nothing changes: the forwarded roles are exactly the session's, as before.

### RoleAuthorityConfig properties

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `Name` | `string` | — | Names the authority in logs and telemetry. 1–64 letters, digits, periods, underscores or hyphens, unique within the service regardless of casing. |
| `Url` | `string` | — | The absolute address AuthProxy asks with `GET`. Must be HTTPS, except for a loopback address or under the `LocalDevelopment` profile. No credentials or fragment. |
| `IdentityVerification` | `BestEffort` \| `Required` | `BestEffort` | What the answer is worth. See [What an answer does](#what-an-answer-does). |
| `Timeout` | `TimeSpan` | `00:00:10` | How long to wait for the answer. Zero or negative leaves the wait unbounded. |
| `ForwardedIdentity` | `ForwardedIdentitySigning` | `null` | Signs the call with the authority's own settings, as [forwarded identity signing](forwarded-identity-signing.md) describes for a service. The authority never borrows a service's or tenant selection's signing material or v2 key ID. Two authorities can share either only if they have the same audience, key ID and normalized destination. Leave unset to send the call unsigned. |

AuthProxy validates every authority at startup and refuses to start with a relative or credential-carrying
address, plain HTTP to another host outside local development, a duplicate or unusable name, or unusable signing
settings.

### What AuthProxy sends

An authority is asked the way a service's own `/.cratis/me` is: the same `x-ms-client-principal`,
`x-ms-client-principal-id`, `x-ms-client-principal-idp` and `x-ms-client-principal-name` headers, the tenant in
`x-cratis-tenant-id` and `Tenant-ID`, and during an [on-behalf session](on-behalf-sessions.md) the represented
user, with the actor and an assertion bound to the authority's own address. It answers the identity envelope a
service answers, and AuthProxy reads its `roles`:

```json
{ "isAuthenticated": true, "isAuthorized": true, "roles": ["Maintainer"], "details": {} }
```

Only strings count as roles. An entry that is not a string, is blank, starts or ends with whitespace, contains a
control character or is longer than 128 characters is left out. One answer contributes at most 100 roles and one
service at most 200 across its authorities. AuthProxy logs a warning whenever it leaves a role out.

### When authorities are asked

- **Browser sessions.** Whenever AuthProxy resolves a caller's identity, it asks every service's `/.cratis/me`
  first and then each service's authorities, in the order they are listed. A request that resolves no tenant
  is not resolved at all, so it carries no authority roles.
- **Bearer routes.** A request on one of the service's [bearer routes](#bearer-routes) asks the service's
  authorities too — never the service's own `/.cratis/me` — about the token's subject and tenant. AuthProxy
  also sends `x-cratis-client-id` with the client the token was issued to (its `azp`, or failing that its
  `client_id`), so an authority can grant roles to a machine client. A token's own role claims are still
  dropped; only the authorities add roles. The answer is remembered per issuer, subject, tenant, service and
  client for `Session:IdentityRevalidationInterval`.

### What an answer does

| Mode | Admits | Contributes roles |
|------|--------|-------------------|
| `BestEffort` (default) | Always: the authority never refuses a caller. | From an answer with a positive verdict, or with no verdict at all. A `403`, a negative verdict, a failure or an unreadable answer contributes none. |
| `Required` | Only an explicit positive (`isAuthorized: true`), exactly as a `Required` service's `/.cratis/me`. A `403` or `isAuthorized: false` refuses with `403`; an unreachable or failing authority refuses with `503`, the way an unavailable service does. | From the positive answer. |

On a bearer route a refusal from a `Required` authority answers `403` with `{"error":"forbidden"}`, or `503` with
`{"error":"service_unavailable"}` when the authority could not be asked.

### How long roles are remembered

The roles are remembered **on the server**, per account, tenant and service, for
`Session:IdentityRevalidationInterval` (ten minutes by default), and they are never written to the readable
`.cratis-identity` cookie. The [sealed authorization record](authentication.md#the-two-identity-cookies) carries a
digest of them instead. A request presenting that record is forwarded with the remembered roles only while the
server still holds roles that match the digest. When they are gone — a restart, another replica, an eviction — or
differ, AuthProxy resolves the caller again and asks the authorities, rather than forwarding fewer roles.

That makes `Session:IdentityRevalidationInterval` the **revocation latency**: a role withdrawn at the authority
can keep being forwarded for up to that long. Set it to zero to ask the authorities on every request. Roles
resolved during an on-behalf session are not remembered at all.

### Trusting a service's own roles

A service's own `/.cratis/me` answer never grants a role by default. Set `TrustServiceRoles: true` on a service
to forward the `roles` that service answers back to the same service, alongside its authorities' roles. They are
never forwarded to another service.

### Telemetry

Every call to an authority is its own `cratis.authproxy.identity.role_authority` span. See
[Telemetry](telemetry.md#spans) for its attributes.

---

## Client credentials

When `ClientCredentials` is configured for a service, AuthProxy exposes `POST /.cratis/token`.
That endpoint forwards the supplied client credentials to the service's verification endpoint and,
on success, issues a bearer token scoped to the configured `RoutePrefix`, along with a refresh token
that can later be exchanged for a new access token without resupplying the client credentials.

`RoutePrefix` defaults to `/api` and is checked against the incoming path, before `StripPathPrefix` removes
anything. For a service with `PathPrefix: /reporting`, set `ClientCredentials.RoutePrefix` to
`/reporting/api` to accept bearer tokens on its API routes (or another explicitly permitted external
prefix). Host routing can distinguish services that share the same `RoutePrefix`. A bearer route may use
exactly the service's own `RoutePrefix`, but no other overlapping prefix; see
[Sharing a prefix with client credentials](#sharing-a-prefix-with-client-credentials).

This creates a one-to-one relationship between:

- the proxied service
- the route prefix the token may access
- the downstream endpoint that verifies the client credentials

The verification endpoint's response can optionally include a `tenant` property, which AuthProxy then
carries on the issued tokens and can resolve into the `x-cratis-tenant-id` header on proxied requests.
See [Back-channel client credentials](authentication.md#back-channel-client-credentials) for the full
token, tenant-resolution, and refresh-token flow.

---

## Bearer routes

A bearer route is a path prefix on a service that is called by programs — a CLI, an MCP client, another
service — with an access token issued by an external authorization server such as Cratis Identity. AuthProxy
stays a relying party: it validates the token and forwards the request, and it never issues these tokens.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authorization": {
        "RequiredClaims": [
          { "Claim": "urn:github:team", "AnyOf": [ "Cratis/direct" ] }
        ]
      },
      "Services": {
        "direct": {
          "Backend": { "BaseUrl": "http://direct:8080/" },
          "Frontend": { "BaseUrl": "http://direct:8080/" },
          "BearerRoutes": [
            {
              "PathPrefix": "/mcp",
              "Issuers": [ { "Issuer": "https://auth.example/" } ],
              "Audiences": [ "direct-api" ],
              "RequiredScopes": [ "direct:read" ],
              "ResourceMetadataUrl": "https://app.cratis.direct/.well-known/oauth-protected-resource/mcp",
              "IdentityProvider": "github",
              "ClaimMappings": {
                "sub": "github_id",
                "preferred_username": "github_login"
              },
              "IgnoreDeploymentRequiredClaims": true,
              "AcceptWithoutIdentityVerification": true
            },
            {
              "PathPrefix": "/v1",
              "Issuers": [ { "Issuer": "https://auth.example/" } ],
              "Audiences": [ "direct-api" ],
              "ResourceMetadataUrl": "https://app.cratis.direct/.well-known/oauth-protected-resource/v1",
              "IdentityProvider": "github",
              "ClaimMappings": {
                "sub": "github_id",
                "preferred_username": "github_login"
              },
              "IgnoreDeploymentRequiredClaims": true,
              "AcceptWithoutIdentityVerification": true
            }
          ]
        }
      }
    }
  }
}
```

This is Direct's shape: Cratis Identity issues tokens with `aud=direct-api` for both `https://app.cratis.direct/mcp`
and `https://app.cratis.direct/v1`. The claim mappings make a token-authenticated request carry the same
`x-ms-client-principal-id` (the numeric GitHub id) and `x-ms-client-principal-name` (the GitHub login) as a
browser session signed in through Direct's GitHub provider, so Direct resolves the same user either way. The
Cratis account id from the token's `sub` is still forwarded, as the `urn:cratis:bearer:subject` claim.

Direct's deployment also requires the `urn:github:team` claim. A browser session gets it from Direct's GitHub
sign-in, which reads team membership from the GitHub API; a Cratis Identity access token does not carry it. Claim
requirements apply to bearer routes by default, so without `IgnoreDeploymentRequiredClaims` every token on these
routes would be refused with `403`. With it, the proxy-wide and service requirements are left out on the route,
AuthProxy logs a warning at startup naming them, and Direct's backend is what decides whether the caller is a member
of the tenant. When Cratis Identity mints a team or membership claim, either remove
`IgnoreDeploymentRequiredClaims` (if the claim is `urn:github:team` itself), or keep it and require the new claim
on the route:

```json
"RequiredClaims": [
  { "Claim": "urn:cratis:membership", "AnyOf": [ "direct" ] }
]
```

`AcceptWithoutIdentityVerification` states the same thing for `/.cratis/me`: Direct answers it for browser
sessions, a bearer route never calls it, and Direct's backend checks the caller's membership of the tenant on
every token-authenticated request instead.

### BearerRouteConfig properties

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `PathPrefix` | `string` | — | The prefix this route covers, for example `/mcp`. Matched case-insensitively on segment boundaries, with the same rules as [anonymous paths](#what-a-valid-entry-looks-like). The longest matching prefix wins. |
| `Issuers` | `BearerIssuerConfig[]` | `[]` | The authorization servers whose tokens are accepted. At least one, unless `PersonalAccessTokens` is declared. |
| `Audiences` | `string[]` | — | The token's `aud` must exactly match at least one of these, including any trailing slash. At least one, unless the route accepts personal access tokens only. |
| `RequireSingleAudience` | `bool` | `false` | When `true`, the JWT must name exactly one audience, and that value must match a configured `Audiences` entry. A token with multiple audiences is refused with `401` and `invalid_token`, even if one matches. When `false`, the audience check accepts a match among multiple audiences. |
| `PersonalAccessTokens` | `{ ResourceKey }` | `null` | Accept personal access tokens of one resource on this route: `ResourceKey` is `direct`, `studio` or `stage-<app-key>`. With `Issuers` the route accepts either kind of credential; without, personal access tokens alone, and it takes no `ResourceMetadataUrl` (its well-known metadata path answers `404`). A token is recognized by its `<resource-key>_pat_` prefix, checked for shape and checksum and for its resource, and handed to the service unchanged; the service verifies it. A value is handled as one kind only and never retried as the other. |
| `RequiredScopes` | `string[]` | `[]` | Scopes the token must carry, every one of them. |
| `ResourceMetadataUrl` | `string` | `null` | Absolute URL of the RFC 9728 protected-resource metadata document. Named in every challenge; its path is forwarded to the backend without authentication and must be outside every bearer-route prefix. |
| `TenantClaimType` | `string` | `tid` | The token claim the tenant is read from. See [Tenancy](tenancy.md#bearer-routes). |
| `EnvironmentClaimType` | `string` | `""` | Optional environment constraint claim. When set, requires `CredentialBinding:Environment` and exactly one non-empty token value equal to it, with no case folding or trimming; missing or mismatched values are refused with `403`. The claim type must have no surrounding whitespace. See [credential binding](tenancy.md#credential-binding). |
| `ClaimMappings` | `map<string, string>` | `{}` | Forwarded claim type → token claim it is read from, replacing all case variants of the target. A missing source refuses the token; mapped `sub`, `preferred_username` and `name` require one usable source value. Targets may not differ only by case or overwrite the route's tenant claim. Claim types containing `:` cannot be keys, because `:` separates configuration sections. |
| `IdentityProvider` | `string` | `bearer` | The identity provider named in the forwarded principal. |
| `ForwardAuthorizationHeader` | `bool` | `false` | Whether the backend also receives the `Authorization` header. |
| `ClockSkew` | `TimeSpan` | `00:00:30` | Allowed clock skew for `exp` and `nbf`. At most `00:05:00`. |
| `RequiredClaims` | `{ Claim, AnyOf }[]` | `[]` | Claim requirements of the route's own, checked against the token's principal after `ClaimMappings`, in addition to the deployment's. Same shape and rules as [`Authorization:RequiredClaims`](authorization.md); a requirement on a role claim is refused at startup, because a token never carries a role. |
| `IgnoreDeploymentRequiredClaims` | `bool` | `false` | Leave the deployment's claim requirements — proxy-wide and the service's — out on this route. For a deployment whose requirements name a claim the token issuer does not mint. Logged as a warning at startup. |
| `AcceptWithoutIdentityVerification` | `bool` | `false` | State that this route's callers are accepted without any service's `/.cratis/me` being asked about them. Required when a service declares `IdentityVerification: Required`; under `BestEffort` it silences the startup warning. See [What a bearer route changes](#what-a-bearer-route-changes). |
| `Dpop` | `BearerRouteDpop` | `null` | Opt-in DPoP policy for sender-constrained tokens. Leave unset to keep refusing them. See [DPoP proof verification](dpop.md#route-policy-and-public-target). |
| `IntrospectionUnavailable` | `Refuse` \| `Accept` | `Refuse` | What the route does with a token whose issuer has `Introspection` configured when that endpoint cannot be asked. `Refuse` answers `503`. `Accept` proceeds on local validation alone and logs a warning; it is a startup error on an MCP route (prefix starting with `mcp`). A token the endpoint reports inactive is always refused. See [Revocation: edge introspection](authentication.md#revocation-edge-introspection). |

### BearerIssuerConfig properties

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `Issuer` | `string` | — | The issuer identifier. The token's `iss` and the issuer metadata's `issuer` must both be exactly this value. HTTPS, or plain HTTP on a loopback host for development. |
| `MetadataAddress` | `string` | RFC 8414 address | The metadata document. Defaults to `/.well-known/oauth-authorization-server` inserted between the issuer's host and path. An OpenID Connect discovery document works too. |
| `RestrictKeyOrigin` | `bool` | `false` | Enable after checking the origin of the issuer's JWKS. When enabled, AuthProxy refuses signing keys from origins other than the metadata origin or `TrustedKeyOrigin`. When disabled, it warns instead. |
| `RequireStrongKeys` | `bool` | `false` | Enable after reviewing signing-key warnings. When enabled, AuthProxy accepts only RSA keys of at least 2048 bits or P-256 EC keys with matching algorithm and certificate details, if supplied. When disabled, it still accepts compatible keys and warns if they would be refused. |
| `TrustedKeyOrigin` | `string` | `null` | Optional additional origin for a provider that intentionally publishes its keys separately from its metadata. See [bearer issuer validation](authentication.md#validation). |
| `TokenTypes` | `string[]` | `at+jwt`, `application/at+jwt` | Accepted JWT `typ` header values, so an ID token cannot be presented as an access token. |
| `Introspection` | `BearerIssuerIntrospectionConfig` | `null` | Ask the issuer, per request, whether a validated token is still active (RFC 7662), so a revoked token is refused within `CacheDuration`. Off when unset. See [Revocation: edge introspection](authentication.md#revocation-edge-introspection). |

### BearerIssuerIntrospectionConfig properties

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `Endpoint` | `string` | — | The introspection endpoint. HTTPS without query, fragment or user information, or plain HTTP on a loopback host for development. |
| `ClientId` | `string` | — | The client AuthProxy authenticates to the endpoint as, with HTTP Basic. |
| `ClientSecret` | `string` | — | The client secret. Supply it from the environment or a secret store, for example `AuthProxy__Services__app__BearerRoutes__0__Issuers__0__Introspection__ClientSecret`; never commit it. |
| `CacheDuration` | `TimeSpan` | `00:00:30` | How long an *active* answer is reused. Between zero and thirty seconds; zero turns the cache off. This is the longest a revoked token can keep working. |
| `Timeout` | `TimeSpan` | `00:00:02` | How long AuthProxy waits for the endpoint. Between 100 ms and ten seconds. |
| `MaximumCachedTokens` | `int` | `10000` | The most active answers kept. When full, further answers are not cached; nothing live is evicted. At least 1. |

### What a bearer route changes

Personal access token (PAT) shape, checksum and resource recognition at the edge are **not authentication**.
PAT requests bypass the proxy's JWT scope, claim and credential-binding checks. The backend must authenticate
and authorize every PAT, including its tenant and resource access; recognition alone does not grant access.

- A request on a bearer route is answered before static files, authentication, provider selection, tenant
  selection and identity enrichment — none of them apply. The one exception is a token AuthProxy issued itself on a
  prefix shared with [client credentials](#sharing-a-prefix-with-client-credentials). [Admission](admission.md) and the trusted-proxy
  boundary run first and apply as to any request.
- For external JWTs, the deployment's [claim requirements](authorization.md) — proxy-wide and the route's service's — apply to
  the token's principal after `ClaimMappings`, unless the route sets `IgnoreDeploymentRequiredClaims`. The
  route's own `RequiredClaims` apply on top either way. A token that does not satisfy them is refused with `403`.
  A requirement on a role can never be met: roles are dropped from every token.
- A bearer route **never calls `/.cratis/me`**, in either identity-verification mode: the endpoint answers for
  browser sessions, not for principals authenticated by a token. The backend must enforce tenant membership.
  - Under explicitly configured `BestEffort`, a `403` from a service's `/.cratis/me` refuses a browser session but not a
    token. AuthProxy starts, and logs a warning for each bearer route in a deployment where some service answers
    `/.cratis/me`, unless the route sets `AcceptWithoutIdentityVerification: true`.
  - Under `Required` (the default), AuthProxy **refuses to start** with a bearer route unless the route sets
    `AcceptWithoutIdentityVerification: true`.

  Setting it is the operator's statement that, on this route, the validated token, its scopes and the claim
  requirements are the whole decision at the edge and the backend answers for the rest.
- Bearer prefixes are full external paths claimed on **every host**, not relative to the owning service's
  `PathPrefix` or restricted by its `Hosts`. They may lie under their own service's `PathPrefix`, but cannot
  overlap another service's `PathPrefix`, even on different hosts. AuthProxy refuses such overlaps at startup.
- A service with bearer routes cannot set `StripPathPrefix: true`: a browser request such as
  `/app/api/mcp/tools` could otherwise be stripped to `/api/mcp/tools` and bypass the bearer policy there.
  AuthProxy refuses this configuration at startup. Set `StripPathPrefix: false` and have the backend serve
  the full external paths, or remove the bearer routes from that service; do not expose the same bearer-only
  backend resource through another service that strips a prefix.
- An accepted request is forwarded straight to the service **backend**, whichever of the service's endpoints
  would otherwise serve that path, with its path and query unchanged. AuthProxy adds no `Service-ID` header; one
  the caller sent is passed through like any other request header that is not an identity header. The backend's
  [activity timeout](#timeouts-and-streaming) applies, with backend → service → root → default precedence,
  including after configuration reloads.
- The session cookie is never read, and the `Cookie` header is not forwarded.
- When any bearer route is configured, a request whose path still carries percent-encoding after the server
  has decoded it (such as an encoded `/`), a backslash, a `;` anywhere in it, repeated `/` separators, or a `.` or
  `..` segment is refused with `400` **before route selection**, including on browser-session paths. A backend
  that decoded or normalized it differently could otherwise serve a bearer resource under browser-session
  authentication or a weaker bearer policy. The `;` starts a path parameter, which Tomcat, Jetty and Spring
  strip before resolving dot segments, so they read `/mcp/..;/api/items` as `/api/items`. Repeated separators can
  hide a stricter nested route, such as `/v1//admin`, or the only bearer prefix, such as `/api//mcp/tools` when
  `/api/mcp` is configured. Clients must send unambiguous paths; there is no browser-session fallback.
- Every refusal is an API-style `400`, `401`, `403` or `503` — or `405` for a method other than `GET` or `HEAD`
  on the `ResourceMetadataUrl` path — never a redirect or a page. See
  [Bearer routes](authentication.md#bearer-routes-access-tokens-from-an-authorization-server).
- A token from a bearer-route issuer is refused with `401` on every path that is **not** one of the issuer's
  bearer routes, even where another bearer scheme (the [JWT Bearer](authentication.md#jwt-bearer-api) handler)
  would accept it. A browser-only surface such as `/api` stays browser-only.
- A route that overlaps an anonymous path, repeats another route's prefix, names no issuer or audience, or
  belongs to a service without a backend is refused at startup, as is one that does not accept callers without
  identity verification in a deployment that requires it.
- With no bearer route configured, the bearer gate leaves requests untouched. Browser sessions still strip
  inbound `x-cratis-token-scope` and `x-cratis-token-client-id` headers and claims in the `urn:cratis:bearer:`
  namespace, which only bearer routes set.

### Sharing a prefix with client credentials

A service can accept tokens from an authorization server and tokens from AuthProxy's own
[client-credentials grant](#client-credentials) on the same paths. Give the bearer route exactly the service's
`ClientCredentials.RoutePrefix`:

```json
"portal": {
  "Backend": { "BaseUrl": "http://portal:8080" },
  "ClientCredentials": { "RoutePrefix": "/api", "VerificationPath": "/.cratis/client-credentials/verify" },
  "BearerRoutes": [
    {
      "PathPrefix": "/api",
      "Issuers": [{ "Issuer": "https://login.example.com" }],
      "Audiences": ["portal-api"],
      "AcceptWithoutIdentityVerification": true
    }
  ]
}
```

Each credential on that prefix is judged by one set of rules, chosen once, and is never retried under the other:

- A token that AuthProxy can unprotect with its own [Data Protection keys](authentication.md#data-protection-keys-and-horizontal-scaling)
  as an unexpired client-credentials access token is AuthProxy's. When it was issued for this service and prefix,
  it continues to client-credentials authentication and is handled exactly as it would be without the bearer route.
  When it was issued for another service or prefix, it is refused with `401`. If it expires before authentication
  completes, it is refused with the route's `401` challenge, never retried as a browser session or another token kind.
- Every other token goes to the bearer route's validation only. That includes a token that resembles an
  AuthProxy token but has been altered, has expired or was issued under another key ring: it cannot be shown to be
  AuthProxy's, so the client-credentials rules never see it, and the bearer route refuses it with `401`.
- A request without a credential receives the bearer route's single challenge, naming its `ResourceMetadataUrl`.
  More than one credential is refused with `400`, as on any bearer route.

Any other overlap stops AuthProxy at startup: a bearer route nested inside a client-credentials prefix or
containing one, or one that overlaps the client-credentials prefix of another service. In those layouts the
path alone no longer tells which service and prefix a token belongs to. Use the same prefix, or prefixes that
do not overlap.

---

## Forwarding the user's access token

By default a backend learns who the user is from the identity headers only. A backend that has to call another
API on the user's behalf, such as Microsoft Graph or a downstream domain API through the on-behalf-of flow,
needs a real access token issued for it. With `AccessToken`, AuthProxy works as a backend for frontend (BFF).
It obtains an access token for the backend's audience for the signed-in user and forwards it as
`Authorization: Bearer <token>`:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "reporting": {
          "Backend": { "BaseUrl": "http://reporting-api:8080/" },
          "Frontend": { "BaseUrl": "http://reporting-web:3000/" },
          "AccessToken": {
            "Scopes": [ "api://reporting/access_as_user" ]
          }
        }
      },
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Microsoft",
            "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>",
            "Scopes": [ "offline_access" ]
          }
        ]
      }
    }
  }
}
```

The backend then validates an ordinary JWT. Its audience is the backend's own app registration, so the
backend can exchange it for downstream tokens without signing anyone in itself.

### ServiceAccessTokenConfig properties

| Property | Type | Description |
|----------|------|-------------|
| `Scopes` | `string[]` | Scopes to request for the backend's audience, for example `api://reporting/access_as_user` (Microsoft Entra ID). |
| `Resource` | `string` | Optional resource indicator ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)) for identity providers that select the audience with `resource`. |
| `Provider` | `string` | Optional OIDC provider name. When set, only users who signed in with that provider get a token. Everyone else is refused. |

At least one of `Scopes` or `Resource` is required, the service needs a `Backend`, and at least one OIDC
provider must be configured. AuthProxy refuses to start otherwise.

### How the token is obtained

- After an OIDC sign-in passes validation, AuthProxy keeps the refresh token the provider issues
  **server-side** when issuing the session cookie. The cookie carries only an unguessable reference to it,
  inside its encrypted ticket. In this OIDC flow, the refresh token, access tokens and ID token never reach
  the browser. Failed sign-ins and identity-link callbacks create no stored token session.
- For each request to the backend, AuthProxy uses that refresh token at the provider's token endpoint
  (`grant_type=refresh_token`) to get a token for the service's scopes. The token is cached per session,
  audience, and selected backend destination, and renewed shortly before it expires. AuthProxy authenticates to the token endpoint with the
  provider's `ClientSecret` or [client credential](authentication.md#client-credentials-certificates-and-federated-credentials),
  and stores a rotated refresh token when the provider issues one. Once a refresh starts, it finishes under
  a ten-second operation timeout independently of browser cancellation, so navigation does not discard
  a received rotation.
- Request `offline_access` (or your provider's equivalent) in the provider's `Scopes`. Without a refresh
  token AuthProxy cannot get access tokens, and logs a warning at each such sign-in.
- Signing out removes the refresh token and every access token kept for the session, even when a refresh
  is in flight. Signing in again replaces the previous token session. Rotation and new audiences do not
  extend an absolute session's original retention deadline. When `Session.SlidingExpiration` is enabled,
  authenticated cookie activity renews token retention even on frontend or non-forwarding routes.

### What is forwarded, and when it is refused

- Only requests that are authenticated by the AuthProxy session and routed to the service's `Backend` get a
  token. AuthProxy writes that token to `Authorization`; the browser must not attach its own bearer token
  alongside the session cookie.
- Requests on [anonymous paths](#anonymous-paths) carry neither identity nor `Authorization` headers.
  Requests to the `Frontend` and machine callers that authenticate with their own bearer token
  ([client credentials](#client-credentials) or JWT bearer) are otherwise forwarded as before. A session
  request to the `Frontend` carries a non-bearer caller `Authorization` header only when the service
  sets [`CallerAuthorizationHeader`](#caller-authorization-header) to `Forward`. A bearer token accompanied
  by the AuthProxy session cookie is refused with `401`, regardless of that setting.
- Tokens stay bound to the backend and audience selected for the request across configuration reloads.
  Changing only `Backend.BaseUrl` obtains a token again instead of reusing one cached for the previous backend,
  even when the session, provider, scopes, and resource are unchanged.
  Each service also has its own backend destination: services that declare the same provider, scopes, and
  resource, even with the same `Backend.BaseUrl`, each obtain and cache their own token and their own rejection backoff.
  If a request captures a token policy and destinations from different configuration versions, AuthProxy
  refuses it with `503` before obtaining or forwarding a token. Retry after the reload completes.
- When no token can be obtained, the request is refused with `401` instead of being forwarded without one.
  This happens when the session has no refresh token, the provider rejects the refresh token, the provider
  cannot be reached, or the user signed in with another provider than `Provider`. An `invalid_grant` error
  refuses that audience without discarding the session or other audiences: it can mean missing consent
  or a resource-specific policy rather than an expired refresh token. Rejections are cached for 30 seconds
  per session, audience, and backend destination to avoid repeatedly redeeming the same refused refresh token. Signing in again
  clears the previous session's rejections. The frontend should treat the `401`
  as a signal to sign in again through `/.cratis/login/{scheme}`; a missing consent or policy requirement
  may also need to be addressed at the provider.

### Running more than one instance

Refresh and access tokens are kept in AuthProxy's memory, encrypted with its
[Data Protection keys](authentication.md#data-protection-keys-and-horizontal-scaling). They do not survive a
restart and are not shared between replicas. With several replicas, route each session to the same replica
(sticky sessions). Otherwise a request that lands on another replica is refused with `401` until the user
signs in again. Sessions that began before `AccessToken` was configured hold no refresh token either, so
their users sign in again once.

## Caller Authorization header

`CallerAuthorizationHeader` controls whether the `Authorization` header a caller sent reaches a service.
It does not change authentication selection: protected requests with both a bearer token and the AuthProxy
session cookie return `401`, including with `Forward`. The session column below applies to non-bearer
caller headers only.

Browser clients must choose one mode per request: omit their own bearer header when using the session,
or omit the AuthProxy session cookie when using a bearer token (`credentials: 'omit'` for browser `fetch`).
For session-authenticated callers whose backend needs a delegated bearer token, configure
[`AccessToken`](#forwarding-the-users-access-token) instead of forwarding a browser-supplied token. See the
[upgrade migration](../upgrading/selected-tenant-and-upstream-headers.md#authentication-selection-behavior-change).

| Value | Requests authenticated by the AuthProxy session | Requests without a session |
|-------|-------------------------------------------------|----------------------------|
| `Default` | removed | kept |
| `Forward` | kept | kept |
| `Strip` | removed | removed |

On non-anonymous routes, a token AuthProxy obtains for the service, and the bearer token of a caller
AuthProxy itself authenticated, are always forwarded. On [anonymous paths](#anonymous-paths), `Authorization`
is removed regardless of this setting unless the path is listed in
[`PassCallerAuthorizationPaths`](#passing-the-callers-authorization-header). AuthProxy's own cookies (the session cookie and the `.cratis-*` cookies) are never forwarded;
every other cookie arrives unchanged.
