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

- **The operator lock**, `Cratis:AuthProxy:Rehearsals:Selection:Enabled`, in AuthProxy.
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
| `Selection.Enabled` | `false` | Opens rehearsal selection and availability overrides. While it is off, nothing is forwarded, any selection a browser holds is removed, and a token that names a rehearsal is refused. |
| `Selection.Service` | empty | The service whose backend confirms selections. Empty uses the default service, or the only service with a backend. |
| `Clients` | empty | Machine clients mapped to the rehearsal they always run in. See [Machine and delegated clients](#machine-and-delegated-clients). |

The confirming service must sign forwarded identity with the HMAC proof (`ForwardedIdentity.Version` `v1`, the default),
because only its `v3` extension covers the rehearsal. AuthProxy refuses to start when the lock is open and no such service
can confirm a selection.

Rehearsal headers are forwarded only to services signed with the HMAC proof. A service that is not signed, or that uses the
`v2` ES256 proof, could not tell them from a forgery: it receives none, and its requests run in production.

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

| Answer | When |
| --- | --- |
| `400` `invalid-request` | The body is not `{ "rehearsal": <name or null> }`, or the name is not a rehearsal name: a letter followed by up to 31 letters, digits or hyphens, and not `Production` or `Main`. |
| `401` `unauthenticated` | Nobody is signed in. |
| `403` `same-origin-required` | The browser said the request came from another site. |
| `403` `disabled-by-operator` | The operator lock is closed. |
| `403` `credential-bound` | The caller is a machine client; its rehearsal comes from its credential. |
| `403` `not-allowed` | The application did not list the rehearsal, or answered `401`, `403` or `404`. An application that does not map the endpoint allows no switching. |
| `409` `on-behalf-session-active` | An [on-behalf session](on-behalf-sessions.md) is active; it keeps the rehearsal it started in. |
| `415` `json-required` | The body is not JSON. |
| `503` `unavailable` | The application did not give an answer. Nothing is stored. |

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
the account. With `none` it answers `403` `not-allowed`. To clear the overrides, post `{ "overrides": null }`.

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
operator lock is closed is refused with `403` and `rehearsal_ambiguous`, `rehearsal_invalid` or `rehearsal_disabled`. It
never quietly runs in production.

AuthProxy passes personal access tokens to the application unopened and writes no rehearsal for them: the rehearsal a
personal access token was issued for is the application's to read from the token.

---

## On-behalf sessions

An [on-behalf session](on-behalf-sessions.md) is pinned to the rehearsal the support user had selected when it started,
like its tenant. Every request in the session runs in that rehearsal, without overrides, whatever the browser selects
afterwards, and selections are refused until it ends. `GET /.cratis/on-behalf` reports the pinned `rehearsal`.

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
