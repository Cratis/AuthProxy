---
title: "On-behalf Sessions"
description: "Let support act on behalf of one user in one tenant while your application confirms a live grant, with both identities forwarded and signed."
---

An on-behalf session lets a support person, or an agent working for support, signed in with **their own**
identity, act on behalf of one specific user in one specific tenant, for one issue. Your application decides
whether that is allowed: AuthProxy only issues the session after the application confirms a live grant, asks again
while the session lasts, and tells the application when the session starts and ends.

The represented user's own sign-in is never used or required, and the actor never sees their credentials.

The feature is off by default. Without an `OnBehalf` section, AuthProxy's on-behalf endpoints answer `404`, no
grant check is ever made and nothing is forwarded differently.

This page is the contract between AuthProxy and the application that grants on-behalf access. It covers:

- [How a session works](#how-a-session-works)
- [Starting and ending a session](#starting-and-ending-a-session) (AuthProxy endpoints the support tool calls)
- [What the application implements](#what-the-application-implements): the grant check and the session notifications
- [What the application receives on every request](#what-the-application-receives-on-every-request)
- [Verifying AuthProxy's tokens](#verifying-authproxys-tokens)
- [Configuration](#configuration)
- [Security notes](#security-notes)

---

## How a session works

1. The actor signs in to AuthProxy as themselves, as usual, and satisfies the deployment's normal
   [authorization](authorization.md) requirements.
2. The actor's tool `POST`s `/.cratis/on-behalf/start` with the tenant, the subject of the user to represent, and
   the issue. AuthProxy checks the actor against `OnBehalf:ActorAuthorization`.
3. AuthProxy calls the application's **grant check**. Only an explicit live answer continues.
4. AuthProxy calls the application's **session started** notification. Only an acknowledged start continues.
5. AuthProxy writes the `.cratis-on-behalf` cookie. From now on, each request from that browser to a
   [permitted service](#which-services-a-session-reaches) is forwarded as the represented user, with the actor and
   a signed assertion beside it.
6. AuthProxy trusts a live answer for at most `OnBehalf:RecheckInterval` (30 seconds by default), and never past
   the grant's `validUntil` or the session's maximum lifetime. After that it asks again.
7. The session ends when the actor ends it, the grant check says the grant is gone, the grant expires, the
   maximum lifetime passes, the actor signs out or another user signs in, the browser enters an invitation,
   registration or account-link flow, or the application refuses the represented user's identity. AuthProxy then
   calls the **session ended** notification once, with the reason.

---

## Starting and ending a session

These endpoints are answered by AuthProxy itself and are never forwarded to a service. Every answer is JSON with
`Cache-Control: no-store`. A refusal has the body `{ "error": "<code>" }`.

### `POST /.cratis/on-behalf/start`

The request must be authenticated as the actor, must come from AuthProxy's own origin, and must have a JSON body:

```http
POST /.cratis/on-behalf/start
Content-Type: application/json

{ "tenant": "<tenant id>", "subject": "<represented user's subject>", "issue": "<issue id>" }
```

Each value is required, at most 256 characters, with no surrounding whitespace or control characters.
`subject` must not be the actor's own subject.

A browser request whose `Sec-Fetch-Site` is anything other than `same-origin` or `none`, or whose `Origin` is
not AuthProxy's own, is refused. A client that is not a browser sends neither header and is not affected.

When the browser still carries a session another actor started, that session is ended with `actor-changed`, and
the application notified, before this actor's session starts. Only the actor's own active session is a conflict.

On success, `200 OK` with the `.cratis-on-behalf` cookie set:

```json
{
  "sessionId": "<opaque session id>",
  "tenant": "<tenant id>",
  "subject": "<represented user's subject>",
  "issue": "<issue id>",
  "startedAt": "2026-09-01T12:00:00+00:00",
  "expiresAt": "2026-09-01T13:00:00+00:00",
  "grantValidUntil": "2026-09-01T12:45:00+00:00"
}
```

The response also has `rehearsal`: the [rehearsal](rehearsals.md#on-behalf-sessions) the actor had selected when the session started, or `null` for production. The session is pinned to it for its whole life, like its tenant.

| Status | `error` | Meaning |
|---|---|---|
| `400` | `invalid-request` | The body is missing, malformed, or names the actor themselves. |
| `401` | `unauthenticated` | Nobody is signed in, or the actor's identity cannot be forwarded. |
| `403` | `actor-not-permitted` | The actor does not satisfy `OnBehalf:ActorAuthorization`. |
| `403` | `same-origin-required` | The browser marked the request as coming from another origin. |
| `403` | `not-granted` | The application said there is no live grant, or it has expired. |
| `404` | `not-enabled` | The `OnBehalf` section is not configured. |
| `409` | `session-active` | This actor already has an on-behalf session on this browser. End it first. |
| `415` | `json-required` | The body is not `application/json`. |
| `503` | `unavailable` | The grant could not be confirmed, or the application did not acknowledge the start. Nothing was issued. |

### `POST /.cratis/on-behalf/end`

Ends the session the request carries, notifies the application and removes the cookie, the identity details
cookie and the sealed identity authorization record. It answers `204 No Content`, including when there was no
session. When the application did not acknowledge the end notification the session has still ended, and the
answer is `502` with `ended-not-acknowledged`. AuthProxy keeps retrying the notification in the background.
If Redis cannot confirm the end, the answer is `503` with `unavailable` and AuthProxy retains the session cookie
so the caller can retry.

Ending a session has no body to prove where the request came from, so it requires one of
`Sec-Fetch-Site: same-origin`, an `Origin` equal to AuthProxy's own, or `Content-Type: application/json`. A
cross-site form can send none of them. Anything else, and any request the browser marks as cross-origin, is
refused with `403` and `same-origin-required`; the session goes on.

### `GET /.cratis/on-behalf`

Describes the current session, re-checking the grant when it is due:

```json
{
  "sessionId": "<opaque session id>",
  "tenant": "<tenant id>",
  "subject": "<represented user's subject>",
  "issue": "<issue id>",
  "startedAt": "2026-09-01T12:00:00+00:00",
  "expiresAt": "2026-09-01T13:00:00+00:00",
  "rehearsal": null,
  "represented": { "identityProvider": "<idp>", "userId": "<subject>", "userDetails": "<name or email>" }
}
```

`rehearsal` is the rehearsal the session is pinned to, or `null` for production.

It answers `404` with `no-session` when there is none, and `503` with `unavailable` when the grant cannot be
checked.

### While a session is active

- The session acts in the tenant the grant was confirmed for. The tenant selection page is not offered, and a
  tenant from the actor's own claims or selection is replaced. A request whose host, sub-host, route or fixed
  configuration addresses a **different** tenant is refused with `403`. Every configured tenant resolution is
  evaluated on its own for this, so the order of `TenantResolutions` does not matter: a `Claim` resolution listed
  first cannot hide a host addressing another tenant.
- A request routed to a service the session may not reach is refused with `403`, carrying the response header
  `x-cratis-on-behalf-refused: service-not-permitted`. The session goes on. See
  [Which services a session reaches](#which-services-a-session-reaches).
- A request to an invitation or registration path, or one carrying a pending invitation or registration,
  continues as the **actor** only after AuthProxy confirms the session ended with `identity-flow-started`.
  If AuthProxy cannot confirm the end, it returns `503` without continuing the flow, keeps the on-behalf
  cookie and does not send `x-cratis-on-behalf-ended`.
  A confirmed [credential link](link.md#link-token-ownership) also ends the session but is refused with `403` before
  the provider challenge. Retry linking as the actor with a token issued to that account. If the application
  does not acknowledge the end for a link confirmation, the session still ends, but AuthProxy returns `502`.
  The response carries `x-cratis-on-behalf-ended: identity-flow-started`.
- A request whose session has just ended is refused with `403`, carrying the response header
  `x-cratis-on-behalf-ended: <reason>`. It is never forwarded as the actor instead. The response also expires the
  identity details cookie and the sealed identity authorization record, so the frontend stops showing the
  represented user. The next request proceeds as the actor.
- A request whose grant cannot be re-checked is refused with `503`. The session is not ended; the next request
  asks again. Requests that need a re-check at the same time share one call to the grant check.
- The `.cratis-on-behalf` cookie is HTTP-only, `SameSite=Lax`, host-only, expires with the session and is kept
  apart from the actor's own session cookie. An agent must keep both cookies between requests.

### Which services a session reaches

The represented user's identity only ever reaches the service named by `OnBehalf:Service`, or the services listed
in `OnBehalf:Services` when it is set. During a session:

- A request routed to any other service is refused with `403` and `x-cratis-on-behalf-refused:
  service-not-permitted`. Requests AuthProxy answers itself, such as its own pages and endpoints, are unaffected.
- [Identity resolution](#what-the-application-receives-on-every-request) only calls `/.cratis/me` on the permitted
  services. Other services are not asked, so their identity details are absent for the session.

List a service in `OnBehalf:Services` only when it must see support access too, and when it verifies the
[forward assertion](#verifying-authproxys-tokens). A service that requires identity verification
(`IdentityVerification: Required`) must be listed: it has to verify every identity, so AuthProxy refuses to start
with a session that could neither ask it nor skip it.

---

## What the application implements

AuthProxy calls three endpoints on the backend of the service named by `OnBehalf:Service`. Each call carries:

| Header | Value |
|---|---|
| `Authorization` | `Bearer <token>`, a signed token described in [Verifying AuthProxy's tokens](#verifying-authproxys-tokens). |
| `x-cratis-tenant-id` | The tenant the session acts in. `Tenant-ID` carries the same value. |
| `x-cratis-on-behalf-actor` | The actor as a client principal: base64 of the [client principal JSON](#the-client-principal-format). Present by default; omitted when `OnBehalf:OmitActorHeaderOnBackChannelCalls` is `true`. |

The calls carry no `x-ms-client-principal`: nobody is signed in as the represented user. Each call times out
after `OnBehalf:Timeout` (10 seconds by default).

Set the server option `Cratis:AuthProxy:OnBehalf:OmitActorHeaderOnBackChannelCalls` to `true` to omit only
`x-cratis-on-behalf-actor` on these three calls. Its default is `false`. The environment variable is
`Cratis__AuthProxy__OnBehalf__OmitActorHeaderOnBackChannelCalls`. The tenant headers, grant query,
notification bodies and Bearer attestation contract are unchanged. This option does not affect forwarded
requests or identity endpoint calls.

The receiver must authenticate each call by [fully verifying its attestation](#verifying-authproxys-tokens),
including replay validation, before deriving the actor from the verified `act` claim. Presence or absence of
the advisory actor header is not authentication. Reject missing or invalid attestations in either mode; do not
accept an empty actor or use query/body actor metadata as an authenticated substitute. Enable omission only
when the receiver implements this contract; it is not an authentication bypass.

### Grant check: `GET /.cratis/on-behalf/grants`

```http
GET /.cratis/on-behalf/grants?subject=<represented subject>&issue=<issue id>&actor=<actor subject>&session=<session id>
```

The query names what is asked. The signed token binds the same facts (`sub`, `issue`, `act`, `sid`, `tenant`);
read them from the token rather than from the query. `session` lets the application refuse a session it has
ended or revoked by identifier.

:::caution[The grant check is the authority on which sessions are live]
Answer not live (`{ "live": false }`, `403` or `404`) for any `sid` the application has recorded as **ended**,
and for any `sid` it has **never acknowledged as started**. This is a requirement, not an option. AuthProxy
shares ended sessions across replicas only with `OnBehalf:SessionStore: Redis`. With the default `Local` store,
another replica or a restarted instance relies on the grant check to refuse a copy of an ended session's cookie.
Refusing an unacknowledged `sid` means a session the application has no record of can never be live, whatever happened to
the started notification.
:::

AuthProxy calls this once before the session starts, and again whenever the remembered answer is older than
`OnBehalf:RecheckInterval`.

**Live.** Answer `200 OK` with:

```json
{
  "live": true,
  "validUntil": "2026-09-01T12:45:00Z",
  "principal": {
    "identityProvider": "<represented user's identity provider>",
    "userId": "<represented subject, exactly as asked>",
    "userDetails": "<name or email>",
    "userRoles": ["<role>"],
    "claims": [{ "typ": "<claim type>", "val": "<claim value>" }]
  }
}
```

- `live` must be the JSON boolean `true`.
- `validUntil` is an ISO 8601 date and time with `Z` or an explicit offset, such as `2026-09-01T12:45:00Z` or
  `2026-09-01T14:45:00+02:00`. A value without one is not an answer: it would mean a different instant on every
  machine. AuthProxy never trusts the grant past it.
- `principal` identifies the represented user, in the [client principal format](#the-client-principal-format).
  `userId` must equal the `subject` asked about. This is how AuthProxy obtains the represented user's identity
  without their credentials: it is forwarded as `x-ms-client-principal` for the whole session, so it must carry
  the roles and claims the application authorizes on. AuthProxy adds the `anonymous` and `authenticated` roles
  and drops any claim in the reserved `urn:cratis:bearer:` namespace.

**Not live.** Answer `200 OK` with `{ "live": false }`, or `403` or `404`.

**Anything else** is treated as no answer and is never live: another status, a timeout, a body over 64 KiB, a
`live` that is not a JSON boolean, a missing or unparseable `validUntil`, a `validUntil` without an offset, a
missing `principal`, or a `userId` other than the one asked about. Before the session starts, that refuses the
start with `503`. During the session, it refuses the request with `503` and asks again on the next one.

### Session started: `POST /.cratis/on-behalf/sessions/started`

```json
{
  "sessionId": "<opaque session id>",
  "tenant": "<tenant id>",
  "issue": "<issue id>",
  "subject": "<represented subject>",
  "actor": { "identityProvider": "<idp>", "userId": "<actor subject>", "userDetails": "<name or email>" },
  "startedAt": "2026-09-01T12:00:00+00:00",
  "expiresAt": "2026-09-01T13:00:00+00:00",
  "grantValidUntil": "2026-09-01T12:45:00+00:00"
}
```

Answer with any `2xx` status to acknowledge it. Any other answer, or no answer, means the session is **not**
issued, so a session the application never recorded cannot exist.

### Session ended: `POST /.cratis/on-behalf/sessions/ended`

```json
{
  "sessionId": "<opaque session id>",
  "tenant": "<tenant id>",
  "issue": "<issue id>",
  "subject": "<represented subject>",
  "actor": { "identityProvider": "<idp>", "userId": "<actor subject>", "userDetails": "<name or email>" },
  "startedAt": "2026-09-01T12:00:00+00:00",
  "endedAt": "2026-09-01T12:20:00+00:00",
  "reason": "grant-not-live"
}
```

| `reason` | When |
|---|---|
| `ended-by-actor` | The actor called `POST /.cratis/on-behalf/end`. |
| `grant-not-live` | The grant check answered not live: revoked, or ended by the application. |
| `grant-expired` | The grant's `validUntil` passed. |
| `lifetime-exceeded` | The session reached `OnBehalf:MaximumLifetime`. |
| `actor-session-ended` | The actor signed out, or their own session ended or was terminated. |
| `actor-changed` | Another user signed in on the browser that held the session, or another actor started a session on it. |
| `represented-identity-denied` | The application's identity endpoint refused the represented user in the tenant. |
| `identity-flow-started` | The browser entered an invitation, registration or account-link flow, which runs as the actor. |

Answer with any `2xx` status. The session has ended whatever you answer. The first notification is sent inline,
is bounded by `OnBehalf:Timeout`, and is not tied to the request that ended the session. If it isn't acknowledged,
AuthProxy retries in the background: the delay starts at 5 seconds and doubles to a 5-minute cap, with ±20%
jitter. It stops retrying after 24 hours from the first end and logs an error with the session ID.

Delivery is at least once; record an end idempotently by `sessionId`. Retries of a recorded end send the same body,
including the original `endedAt` and `reason`, with a fresh attestation token. With Redis configured, any replica
can deliver a pending notification, including after the replica that recorded it restarts.

The notification is sent when AuthProxy notices the end. A session that ends because its actor simply stops
making requests is reported at the next request, or never. Treat `expiresAt` from the started notification as
the latest time the session can have lasted.

---

## What the application receives on every request

During an on-behalf session, every forwarded request carries:

| Header | Value |
|---|---|
| `x-ms-client-principal` | The **represented user**, exactly as the grant check identified them, so authorization uses their roles and claims. `x-ms-client-principal-id` and `x-ms-client-principal-name` follow it. |
| `x-cratis-tenant-id` | The session's tenant. `Tenant-ID` carries the same value. |
| `x-cratis-on-behalf-actor` | The **actor**, encoded exactly like `x-ms-client-principal`: base64 of the client principal JSON. |
| `x-cratis-on-behalf-assertion` | A signed token binding the two identity headers, the tenant, the session, the issue, and this request's method, path and service. |

Verify `x-cratis-on-behalf-assertion` before believing either identity header, as described in
[Verifying AuthProxy's tokens](#verifying-authproxys-tokens). An application that does not verify it must at least
never accept `x-cratis-on-behalf-actor` from anything other than AuthProxy.

Recording the actor and the represented user together, as a `CausedBy` chain, is a companion feature in Arc,
tracked in [Cratis/Arc#3535](https://github.com/Cratis/Arc/issues/3535) and not yet released. Arc accepts on-behalf
forwards only when the application explicitly opts in and configures their verification: an issuer, an audience
and public keys matching AuthProxy's `OnBehalf:Attestation`. Until that is in place, verify the assertion in the
application yourself.

AuthProxy removes every inbound header that begins with `x-cratis-on-behalf` or `x-ms-client-principal`, so a
caller can never supply them.

No credential of the actor's is forwarded during a session: the `Authorization` header is removed. A service that
requires a [user access token](services.md#forwarding-the-users-access-token) is refused with `403` during a session, because the only token
AuthProxy holds is the actor's.

When the service has identity resolution configured, AuthProxy calls `/.cratis/me` with the represented user as
the principal and the session's tenant. During a session that call also carries `x-cratis-on-behalf-actor` and
an `x-cratis-on-behalf-assertion` bound to `GET`, the identity endpoint's path and the service, so the
application can tell support access from the user's own sign-in there too. Verify it exactly as for a forwarded
request. Only the [permitted services](#which-services-a-session-reaches) are asked, and no remembered answer is
used or kept: an answer from the user's own sign-in never stands in for one about support access, nor the other
way round.

A refusal there ends the session with `represented-identity-denied`. The actor's own session is not terminated,
even with `Session:TerminateOnIdentityDenial`.

### The client principal format

```json
{
  "identityProvider": "<provider>",
  "userId": "<subject>",
  "userDetails": "<name or email>",
  "userRoles": ["anonymous", "authenticated", "<role>"],
  "claims": [{ "typ": "<claim type>", "val": "<claim value>" }]
}
```

---

## Verifying AuthProxy's tokens

Every call to the application and every forwarded request carries a short-lived RS256 JWS, signed with
`OnBehalf:Attestation`. It uses the same construction as the [sign-in notification envelope](sign-in.md#the-signed-envelope).

| Claim | Meaning |
|---|---|
| `iss`, `aud` | `OnBehalf:Attestation:Issuer` and `OnBehalf:Attestation:Audience`. |
| `kid` header | The signing key. |
| `iat`, `nbf`, `exp` | Valid for `OnBehalf:Attestation:Lifetime`, 60 seconds by default. |
| `jti` | A random identifier, unique per token. |
| `purpose` | `on-behalf-grant-check`, `on-behalf-session-started`, `on-behalf-session-ended`, or `on-behalf-forward`. |
| `sub` | The represented user's subject. |
| `act` | The actor, as an [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693#name-act-actor-claim) actor claim: `{ "sub": "<actor subject>", "idp": "<actor identity provider>" }`. |
| `tenant` | The tenant the session acts in. |
| `issue` | The issue the grant was given for. |
| `sid` | The on-behalf session identifier. |

A call to the application also carries:

| Claim | Meaning |
|---|---|
| `htm`, `htu` | The method and target of the call, the target without query and fragment ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). |
| `body_hash` | Unpadded base64url SHA-256 of the exact body. The grant check has no body, so it hashes the empty body. |

A forwarded request and the identity endpoint call made during a session (`purpose` `on-behalf-forward`) also
carry:

| Claim | Meaning |
|---|---|
| `htm` | The method of the request, such as `GET` or `POST`. |
| `htu` | The absolute path of the request as it reaches the backend, percent-encoded, without scheme, host, query or fragment: after a service's `StripPathPrefix` and including the base path of the backend's `BaseUrl`. For the identity call, the path of `/.cratis/me` under the backend's `BaseUrl`. |
| `svc` | The name of the configured service the request is sent to, as written in `Services`. |
| `principal_hash` | Unpadded base64url SHA-256 of the exact `x-ms-client-principal` value. |
| `actor_hash` | Unpadded base64url SHA-256 of the exact `x-cratis-on-behalf-actor` value. |

A forwarded request's `htu` is a path rather than a URL because the backend sees AuthProxy's internal address, not
the one the browser used.

Grant-check and session-notification attestations do not contain `actor_hash`, `principal_hash` or `svc`.
Their signed `act` claim identifies the actor independently of the advisory actor header. Omitting that header
therefore does not change their attestation or its validation. Forwarded requests and identity endpoint calls
still carry the actor header and its `actor_hash` binding; `OmitActorHeaderOnBackChannelCalls` does not change
those headers, claims or verification requirements.

To verify a token:

1. Select the public key by `kid` from your pinned key set, require RS256 and verify the signature.
2. Validate `iss`, `aud`, `exp` and `nbf` against the expected issuer, audience and current time.
3. Require the `purpose` the endpoint expects.
4. For a call, compare `htm` and `htu` with the request, and `body_hash` with the raw body read before
   deserializing.
5. For a forwarded request or identity call, require `htm` to equal the request method and `htu` to equal the
   raw request path the backend received (its path base and path, percent-encoded, without the query), require
   `svc` to name this service, and compare `principal_hash` and `actor_hash` with the SHA-256 of the exact
   header values. A mismatch means the assertion was lifted from another request or sent to another service.
6. Reject a `jti` already seen within the token lifetime.
7. Only after all validation succeeds, take `sub`, `act`, `tenant`, `issue` and `sid` from the verified token,
   not from headers, the query or body. The actor is `act.sub` together with `act.idp`.

AuthProxy publishes no JWKS document. Pin the public keys in the application's configuration.

---

## Configuration

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "portal": { "Backend": { "BaseUrl": "https://portal.internal" } }
      },
      "OnBehalf": {
        "Service": "portal",
        "Services": [ "portal" ],
        "ActorAuthorization": {
          "RequiredClaims": [ { "Claim": "roles", "AnyOf": [ "support" ] } ]
        },
        "RecheckInterval": "00:00:30",
        "MaximumLifetime": "01:00:00",
        "Timeout": "00:00:10",
        "Attestation": {
          "Issuer": "https://auth.example.com",
          "Audience": "portal",
          "ActiveKeyId": "on-behalf-2026-09",
          "Lifetime": "00:01:00",
          "SigningKeys": [
            { "KeyId": "on-behalf-2026-09", "PrivateKeyPem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----" }
          ]
        }
      }
    }
  }
}
```

| Setting | Default | Meaning |
|---|---|---|
| `Cratis:AuthProxy:OnBehalf` | unset | Enables on-behalf sessions. Unset, the feature does not exist. |
| `OnBehalf:Service` | required | The service whose backend answers the grant check and receives the notifications. It must declare a `Backend` with an absolute HTTPS `BaseUrl` (HTTP only for loopback). |
| `OnBehalf:Services` | `[]` | The services a session may reach. Empty, only `OnBehalf:Service` is reachable. When set, it must name configured services, include `OnBehalf:Service`, and include every service whose `IdentityVerification` is `Required`. |
| `OnBehalf:ActorAuthorization:RequiredClaims` | required | The claims an actor must carry, with the same semantics as [authorization requirements](authorization.md). At least one is required. They apply on top of the deployment's own requirements. |
| `OnBehalf:RecheckInterval` | `00:00:30` | How long a live answer is trusted. Between 1 second and 5 minutes. This is the longest a revoked grant can go on being honored on one instance. |
| `OnBehalf:MaximumLifetime` | `01:00:00` | The longest a session may last, however long the grant is valid. Between 1 minute and 24 hours. |
| `OnBehalf:SessionStore` | `Local` | `Local` keeps ended sessions and pending notifications in memory. `Redis` shares them across replicas. |
| `OnBehalf:Redis:ConnectionString` | unset | Required in Redis mode. Supply it as a secret and use TLS (`ssl=true`). |
| `OnBehalf:Redis:AllowInsecureConnection` | `true` | Allows plaintext Redis for compatibility. Set to `false` to require TLS. |
| `OnBehalf:Redis:KeyPrefix` | `Cratis.AuthProxy:OnBehalf` | Namespace for the store. Use 1–128 printable ASCII characters, excluding spaces and braces. |
| `OnBehalf:Timeout` | `00:00:10` | How long AuthProxy waits for each call to the application. Between 1 and 60 seconds. |
| `OnBehalf:OmitActorHeaderOnBackChannelCalls` | `false` | Omits only `x-cratis-on-behalf-actor` from grant checks and session started/ended notifications. The receiver must verify the attestation and derive the actor from `act`. Forwarded requests and identity calls are unchanged. |
| `OnBehalf:Attestation:Issuer` | required | Written to `iss`. |
| `OnBehalf:Attestation:Audience` | required | Written to `aud`. |
| `OnBehalf:Attestation:ActiveKeyId` | required | The key that signs. It must name exactly one configured key. |
| `OnBehalf:Attestation:SigningKeys` | required | Each a `KeyId` and a PEM-encoded RSA `PrivateKeyPem` of at least 2048 bits. Supply the key from a secret store. |
| `OnBehalf:Attestation:Lifetime` | `00:01:00` | Each token's lifetime. Between 10 and 60 seconds. |

Environment variables use the `Cratis__AuthProxy__OnBehalf__` prefix, for example
`Cratis__AuthProxy__OnBehalf__Service=portal`.

AuthProxy validates the section at startup and refuses to start with an unknown service, a `Services` list that
names an unknown service or leaves out `Service` or a `Required` identity verifier, no actor requirement, missing
or unusable signing keys, a value outside its range, or an invalid session store configuration.

To rotate a key, add the new key to `SigningKeys`, publish its public half to the application, then move
`ActiveKeyId` to it. Keep the previous key until every token it signed has expired.

### Session store

Use `Local` (the default) for an in-memory store. AuthProxy logs a startup warning when on-behalf sessions use
`Local`: only the replica that recorded the end refuses the ended session and retries its notification. Both
records are lost on restart. Leave `OnBehalf:Redis` unset in this mode.

Use `Redis` to share ended sessions and pending notifications across replicas. Restart AuthProxy after changing
the store or its Redis settings. Enable Redis persistence and use the `noeviction` policy; loss of Redis data
can lose ended-session records and pending notifications. Use a dedicated `KeyPrefix` per deployment. This store
is separate from `DataProtection:Redis` and `Dpop:ReplayStore:Redis`. Replicas must share the same
[data protection key ring](data-protection.md) to read pending records, which AuthProxy seals before writing them.
Supply the connection string as a secret, for example as `Cratis__AuthProxy__OnBehalf__Redis__ConnectionString`.
Use TLS (`ssl=true`) for Redis. For compatibility, AuthProxy still allows plaintext by default and logs a startup
warning when the connection uses plaintext. A future major release will require TLS. To require TLS now, set
`Cratis__AuthProxy__OnBehalf__Redis__AllowInsecureConnection=false`.
Use the StackExchange.Redis connection-string form (`host:6380,ssl=true,...`); `rediss://` URIs are not parsed
and are refused.

| Operation when Redis is unavailable | Result |
|---|---|
| Start a session | `503 unavailable`; AuthProxy does not check the grant, notify the application, or issue a cookie. |
| Resolve a session for its actor | `503`; AuthProxy retains the cookie and does not use a cached grant. |
| Resolve a session without its actor | AuthProxy never uses the on-behalf identity. |
| End a session | `503 unavailable`; AuthProxy does not report an end, notify the application, clear the cookie, or buffer the write locally. Retry the end when Redis is reachable. |
| Retry end notifications | Already-committed notifications resume when Redis is reachable. |

The Redis retry queue holds at most 16,384 pending notifications per key prefix. Expired notifications are
removed independently of delivery. If the queue is full, AuthProxy still records the end and calls the
application once, but logs an error instead of scheduling a retry if that call is not acknowledged.

During a partial Redis outage, a replica that cannot reach Redis refuses on-behalf requests and cannot confirm an end.
Replicas that can reach Redis may still honor the session while its grant remains live, until an end is successfully committed to Redis.
An end counts as committed once the Redis primary accepts it. With asynchronous replication, a failover before the
marker replicates can lose it; use a Redis deployment that does not acknowledge writes it can lose on failover.

---

## Security notes

- **The application decides.** AuthProxy never issues a session without a live grant and an acknowledged start,
  and never continues one past an answer that is not live. Every failure goes toward the actor not acting as
  anybody: an unreachable application refuses requests rather than forwarding them as either identity.
- **Revocation is bounded by the re-check interval.** A revoked grant is honored for at most
  `OnBehalf:RecheckInterval` after the last live answer, per AuthProxy instance. The grant check receives the
  session identifier, so the application can also end one session without revoking the grant.
- **Two gates for the actor.** The actor must pass the deployment's normal authorization as themselves, and
  `OnBehalf:ActorAuthorization`. Keep this narrow: it decides who may ask the application for a grant at all.
- **The cookie is worth nothing alone.** It holds the protected session record, sealed with the deployment's
  [data protection keys](data-protection.md), and never any credential or the represented user's details.
  A request whose signed-in caller is not the actor it names ends the session instead of using it.
- **The grant check stays authoritative for ended sessions.** Only the Redis store shares ended sessions
  across replicas. With the default `Local` store, another replica or a restarted instance relies on the grant
  check to refuse a copy of an ended session's cookie. In both modes the grant check
  [must refuse](#what-the-application-implements) every `sid` recorded as ended and every `sid` never
  acknowledged as started.
- **No credentials cross.** The represented user's sign-in is never used. The actor's own credentials are never
  forwarded during a session, so the application never sees one identity's credential on a request attributed to
  the other.
- **Cross-site starts and ends are refused.** Starting a session needs a JSON body, which a cross-site form cannot
  send without a CORS preflight that AuthProxy never answers. Starting and ending are both refused for a request
  the browser marks as cross-origin, and ending needs a same-origin marker or a JSON content type.
- **Both identities are signed, per request.** The assertion binds the exact identity header values, the tenant,
  the session, the issue, and the request's method, path and service, so it cannot be replayed against another
  request or another service. Verify it, and keep the application's backend reachable only through AuthProxy.
- **The service is fixed.** The represented user's identity never reaches a service outside
  `OnBehalf:Service` or `OnBehalf:Services`, neither on a forwarded request nor on an identity call.
- **The tenant is fixed.** A session never moves into a tenant other than the one its grant was confirmed for,
  whatever order the tenant resolutions are listed in.
- **Identity flows run as the actor.** Invitations, registrations and account links end the session, so none of
  them is ever completed as the represented user.
- **Personal data.** The notifications carry the actor's and the represented user's identifiers. Handle and retain
  them in the application accordingly.
