---
title: "Rehearsals"
description: "Let signed-in users select a rehearsal and availability overrides through AuthProxy, confirmed by the application and forwarded under the v3 signed-identity proof."
---

# Rehearsals

A rehearsal is a stage inside the production deployment, declared by the application: the same code, its own data. AuthProxy
lets a signed-in user select one and set availability overrides, asks the application to confirm the choice, and forwards
it to the application under the [forwarded identity proof](forwarded-identity-signing.md). A caller can never name a
rehearsal or overrides in a header: AuthProxy strips `x-cratis-rehearsal`, `x-cratis-branch`,
`x-cratis-availability-overrides` and `x-cratis-availability-override-permission` from every request and writes the
first, third and fourth itself.

Rehearsal selection is closed by default. Two locks must both be open before anything is selected:

- **The operator lock**, `Cratis:AuthProxy:Rehearsals:Selection:Enabled`, in AuthProxy, optionally overridden by a
  [live source](#change-the-operator-lock-without-a-restart).
- **The application's switching setting** and policy, which decide who may select which rehearsal and with which
  override permission.

---

## Open the operator lock

```json
{
  "Cratis": {
    "AuthProxy": {
      "Rehearsals": {
        "Selection": {
          "Enabled": true,
          "Service": "portal"
        }
      }
    }
  }
}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `Selection.Enabled` | `false` | Opens rehearsal selection and availability overrides. With a `Source`, the configured default. While it is off, nothing is forwarded, any selection a browser holds is removed, and a token that names a rehearsal is refused. |
| `Selection.Service` | empty | The service whose backend confirms selections. Empty uses the default service, or the only service with a backend. |
| `Selection.Source` | unset | A live source of the lock. See [Change the operator lock without a restart](#change-the-operator-lock-without-a-restart). |
| `Clients` | empty | Machine clients mapped to the rehearsal they always run in. See [Machine and delegated clients](#machine-and-delegated-clients). |

The confirming service must sign forwarded identity with the HMAC proof (`ForwardedIdentity.Version` `v1`, the default),
because only its `v3` extension covers the rehearsal. AuthProxy refuses to start when the lock is open and no such service
can confirm a selection.

Rehearsal headers are forwarded only to services signed with the HMAC proof. A service that is not signed, or that uses the
`v2` ES256 proof, could not tell them from a forgery: it receives none. AuthProxy refuses requests with a recognized
rehearsal from a bearer route, an AuthProxy-issued client token, or an on-behalf session rather than forwarding them
without the rehearsal. Ordinary browser sessions still run in production on these services.

### Change the operator lock without a restart

`Selection.Enabled` is the configured default. An operator console such as Cratis Direct can serve a live value that
wins over it, so the lock opens or closes without a deployment:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Rehearsals": {
        "Selection": {
          "Enabled": false,
          "Source": {
            "Url": "https://direct.example.com/environments/production/rehearsal-selection",
            "Credential": "<from a secret>",
            "RefreshInterval": "00:00:30",
            "MaxStaleness": "00:10:00"
          }
        }
      }
    }
  }
}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `Source.Url` | | The absolute URL to poll. It must use HTTPS; HTTP is allowed only in the `LocalDevelopment` [profile](backend-tls.md). |
| `Source.Credential` | | A secret of at least 32 visible ASCII characters, sent as `Authorization: Bearer <credential>`. It identifies the environment to the source. Supply it from a secret, for example `Cratis__AuthProxy__Rehearsals__Selection__Source__Credential`. |
| `Source.RefreshInterval` | `00:00:30` | The time between two polls, between 5 seconds and 1 hour. Each wait varies by up to a tenth either way, so replicas do not poll in step. |
| `Source.MaxStaleness` | `00:10:00` | How long the last live value is kept after the source was last reached. Longer than `RefreshInterval`, at most 1 day. |

Each AuthProxy instance polls `GET Url` and expects:

```http
HTTP/1.1 200 OK
Content-Type: application/json
ETag: "42"

{ "enabled": true, "version": 42 }
```

- `version` is a 64-bit integer the source increases with every change. A value with a lower version than the last one
  AuthProxy has seen is ignored, so an old answer cannot reopen or close the lock.
- AuthProxy sends the `ETag` back as `If-None-Match`. A `304 Not Modified` confirms the value it holds.
- Until the source has answered, the configured default applies.
- When the source cannot be reached, answers with an error, or answers something other than the JSON above, AuthProxy
  keeps the last live value until `MaxStaleness` has passed since it last reached the source. Then the configured default
  applies again, until the source answers.
- Redirects are not followed, so the credential is sent only to the configured URL. Neither the URL nor the credential
  is logged.
- AuthProxy starts and reports ready without the source.

AuthProxy sees a change at its next poll. Closing the lock then takes effect for new selections and for every request
carrying an existing one: nothing is forwarded and the selection is removed, exactly as when `Enabled` is turned off in
configuration. A token that names a
rehearsal is refused while the lock is closed.

Every change of the lock is logged with the old and new state and where the new state comes from: `configured`,
`live`, or `fallback` when the live value has gone stale. It is also counted in
[telemetry](telemetry.md#metrics) as `cratis.authproxy.rehearsals.selection.lock.changes`.

With a source configured, AuthProxy treats the lock as one that can open at any time: startup validation requires a
service that can confirm a selection, and allows `Clients` even while `Enabled` is `false`.

---

## Select a rehearsal

A page served through AuthProxy posts the choice as JSON from the same origin:

```http
POST /.cratis/select-rehearsal
Content-Type: application/json

{ "rehearsal": "Staging" }
```

AuthProxy asks the application, with the signed identity of the user and in the request's tenant:

```http
GET /.cratis/rehearsals/selectable?purpose=select&rehearsal=Staging
```

The application answers with the rehearsals the user may select and the override permission:

```json
{ "rehearsals": ["Staging"], "overridePermission": "narrow" }
```

When the rehearsal is listed, AuthProxy stores it in the sealed `.cratis-rehearsal` cookie, bound to the signed-in
account, and answers `200` with `{ "rehearsal": "Staging", "overridePermission": "narrow" }`. The rehearsal is spelled as
the application declares it. To leave the rehearsal, post `{ "rehearsal": null }`.

When the user may not select the rehearsal, the application leaves it out of the list and says why:

```json
{ "rehearsals": [], "overridePermission": "none", "refusal": "not-available" }
```

AuthProxy stores nothing and passes the reason through, so the page can tell the user whom to ask:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json

{ "refusal": "not-available", "error": "not-allowed" }
```

`error` retains the earlier value: `not-allowed` if the application refuses, or `disabled-by-operator` if
AuthProxy's operator lock is closed. Read `refusal` for the specific reason.

| Refusal | Who decided | Meaning |
| --- | --- | --- |
| `not-available` | The application | The rehearsal is not available to the user. The operator can grant it. |
| `forbidden` | The application | The user does not satisfy the rehearsal's authorization. The application owner decides. Also answered when the application refused without a reason, answered `401`, or gave a reason that is not a lowercase word with hyphens. |
| `switching-not-allowed` | The application | The application does not allow rehearsal switching. An application that does not map the endpoint (`404`) allows none. |
| `undeclared` | The application | The application does not declare the rehearsal. |
| `operator-lock-closed` | AuthProxy | The [operator lock](#open-the-operator-lock) is closed. This is the refusal for the `disabled-by-operator` switching status. AuthProxy does not ask the application. |

The application can also answer `403` with `{ "refusal": "..." }`. Any other reason the application gives in the same
shape is passed through unchanged.

Other answers:

| Answer | When |
| --- | --- |
| `400` `invalid-request` | The body is not `{ "rehearsal": <name or null> }`, or the name is not a rehearsal name: a letter followed by up to 31 letters, digits or hyphens, and not `Production` or `Main`. |
| `401` `unauthenticated` | Nobody is signed in. |
| `403` `same-origin-required` | The browser said the request came from another site. |
| `403` `credential-bound` | The caller is a machine client; its rehearsal comes from its credential. |
| `409` `on-behalf-session-active` | An [on-behalf session](on-behalf-sessions.md) is active; it keeps the rehearsal it started in. |
| `415` `json-required` | The body is not JSON. |
| `503` `unavailable` | The application did not give an answer. Nothing is stored. |

These answers carry `{ "error": "..." }`.

### Revalidation

Every request with a selection is confirmed again with `purpose=revalidate` once
[`Cratis:AuthProxy:Session:TenantRevalidationInterval`](tenant-selection.md) (default 10 minutes) has passed since the
last confirmation for that account, tenant and rehearsal. Unlike a selected tenant, a rehearsal is never trusted
indefinitely: with an interval of zero, every request is confirmed. The `purpose` lets the application audit real
selections only.

- Confirmed: AuthProxy forwards the rehearsal.
- Refused: the request runs in production, and the selection is removed.
- No answer: the request runs in production, and the selection is kept for the next request.

A cookie written for another account, or that cannot be unsealed, is removed and the request runs in production.

---

## Set availability overrides

Availability overrides switch parts and audiences on or off for the signed-in user. They use the v1 bitset text form
`v1.<manifestVersion>.<base64url bits>`, produced by the application's tooling:

```http
POST /.cratis/availability-overrides
Content-Type: application/json

{ "overrides": "v1.0123456789abcdef.BQ" }
```

AuthProxy confirms the user's override permission in the selected rehearsal, or in production, the same way as a
selection. With `narrow` or `widen` it stores the overrides in the sealed `.cratis-availability-overrides` cookie, bound to
the account. With `none` it answers `403` with `{ "refusal": "not-allowed", "error": "not-allowed" }`. When the application refuses the selected
rehearsal itself, or the operator lock is closed, the refusal is passed through as for a
[selection](#select-a-rehearsal). To clear the overrides, post `{ "overrides": null }`.

On each request, AuthProxy forwards the overrides only together with the permission the application confirmed:

```text
x-cratis-availability-overrides: v1.0123456789abcdef.BQ
x-cratis-availability-override-permission: narrow
```

AuthProxy checks only the shape. Whether each override stays within the permission, and whether the manifest version is
current, is the application's decision. Overrides never fail a request.

---

## Discover what may be switched

A tool asks AuthProxy what it may switch:

```http
GET /.cratis/switching
```

```json
{
  "proxy": true,
  "tenant": "selectable",
  "rehearsal": "selectable",
  "user": "fixed",
  "currentRehearsal": "Staging"
}
```

| Field | Values |
| --- | --- |
| `tenant` | `selectable` when [tenant selection](tenant-selection.md) is configured, otherwise `fixed`. `fixed` during an on-behalf session. |
| `rehearsal` | `selectable`, or `disabled-by-operator` while the operator lock is closed. The application reports its own lock at `/.cratis/me`. |
| `user` | Always `fixed`: AuthProxy never lets a user switch identity. |
| `currentRehearsal` | The rehearsal the request runs in, or `null` for production. |

---

## Machine and delegated clients

A client that is not a browser never selects a rehearsal and never sends one in a header. AuthProxy finds it, in order:

1. **In the token.** On a [bearer route](authentication.md#bearer-routes-access-tokens-from-an-authorization-server), a `rehearsal` claim, or a scope or role
   `rehearsal:<Name>` granted by the identity provider, for example to an MCP client acting for a user.
2. **In the client registration.** The token's client (`azp` or `client_id` on a bearer route, `client_id` of a
   [client credentials](authentication.md#back-channel-client-credentials) token AuthProxy issued) mapped in `Rehearsals:Clients`.
3. **Otherwise production.**

```json
{
  "Cratis": {
    "AuthProxy": {
      "Rehearsals": {
        "Selection": { "Enabled": true },
        "Clients": { "nightly-import": "Staging" }
      },
      "Services": {
        "portal": {
          "BearerRoutes": [
            {
              "PathPrefix": "/mcp",
              "Rehearsals": { "ClaimType": "rehearsal", "ScopePrefix": "rehearsal:" }
            }
          ]
        }
      }
    }
  }
}
```

A bearer route's `Rehearsals` settings name the claim and the scope or role prefix it recognizes; leave either empty to
recognize none. A token that names two rehearsals, names something that is not a rehearsal name, or names one while the
operator lock is closed is refused with `403` and `rehearsal_ambiguous`, `rehearsal_invalid` or `rehearsal_disabled`.
When a bearer route or an AuthProxy-issued client token resolves a rehearsal but the target service does not use
forwarded identity `v1`, AuthProxy returns `403` with `rehearsal_unsupported` and does not forward the request. An
anonymous route never receives the rehearsal headers, so it refuses machine (AuthProxy-issued client-credentials) and
[on-behalf](#on-behalf-sessions) rehearsals the same way even when the service uses `v1`. On a
bearer route, the same refusal applies when the destination and signing settings cannot be taken from the same snapshot,
or when a token selector is enabled and a custom
`IBearerTokenValidator` does not supply `BearerTokenValidation.VerifiedClaims`. Custom validators must supply claims from
the verified token before projection, using an empty list only when the verified claim set is empty.

AuthProxy passes personal access tokens to the application unopened and writes no rehearsal for them: the rehearsal a
personal access token was issued for is the application's to read from the token.

---

## On-behalf sessions

An [on-behalf session](on-behalf-sessions.md) is pinned to the rehearsal the support user had selected when it started,
like its tenant. Every request in the session runs in that rehearsal, without overrides, whatever the browser selects
afterwards, and selections are refused until it ends. If the destination cannot receive the rehearsal, AuthProxy returns
`403` with `rehearsal_unsupported` without forwarding. `GET /.cratis/on-behalf` reports the pinned `rehearsal`.

---

## The proof

AuthProxy signs a request carrying any rehearsal header with the `v3` proof: the `v1` proof with
`Cratis.AuthProxy.ForwardedIdentity.v3` as the first line of its canonical input and the three headers covered. See
[Forwarded Identity Signing](forwarded-identity-signing.md#rehearsals-and-the-v3-proof).

## From Aspire

```csharp
authproxy
    .WithRehearsalSelection("portal")
    .WithRehearsalClient("nightly-import", "Staging");
```
