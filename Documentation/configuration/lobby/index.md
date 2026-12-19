---
title: "Lobby"
description: "The AuthProxy lobby finishes onboarding for users who cannot enter the application directly, through invitations or self-serve registration."
---

# Lobby

AuthProxy uses the lobby to finish onboarding when a user cannot enter the application directly
after authentication.

Use the lobby documentation based on the onboarding outcome you need:

- [Invitation for Creating Organization](invitation-for-creating-organization.md) — invite a user
  who should create a new organization after they sign in.
- [Invitation to Organization](invitation-to-organization.md) — invite a user directly into an
  existing organization.
- [Registration](registration.md) — let a user start a self-serve registration flow that ends in
  organization creation. If the user should join an existing organization, invite them instead.

## Shared invitation routing

AuthProxy compares the validated invitation's configured `TenantClaim` value with the tenant resolved for the
request. That equality is observational routing evidence, not issuer identity: it proves only that both observed
values are equal. It does not prove which tenant issued the invitation, because any authority holding the invitation
signing key can write the claim.

| Observed tenant relation | `MatchingTenantInvitationDestination` | Successful completion destination |
|--------------------------|---------------------------------------|-----------------------------------|
| Matching | `ReturnUrl` (default) | The invitation challenge's return URL. |
| Matching | `Lobby` | `Lobby.Frontend.BaseUrl`, with the invitation ID query parameter when enabled. |
| Nonmatching | Either value | `Lobby.Frontend.BaseUrl` when configured; otherwise the return URL. |
| Unresolved | Either value | `Lobby.Frontend.BaseUrl` when configured; otherwise the return URL. |

The destination setting changes only the matching row. It does not change validation, staging, exchange, recipient
binding, attestations, transaction consumption, cookies, or sessions.

### Landing destination

Set `Cratis:AuthProxy:Invite:LandingDestinationClaim` (conventionally `landing_destination`) to let a signed
invitation name where the invitee lands after a successful completion. It is off while the setting is empty. When the
token carries a single, safe value, that path **replaces the return URL** in the rows above. It never replaces the
Lobby: the Lobby rows are unchanged, and the destination applies only where the return URL would have been used,
including when the Lobby is selected but not configured. A reopened, already completed invitation link also goes to it
instead of `/`.

The value must be a same-site relative path starting with a single `/`, made only of printable ASCII (percent-encode
anything else, for example `/caf%C3%A9`), with no fragment (`#`). In the path, `%` may only introduce a two-digit
hex escape, and never an encoded slash, backslash or dot (`%2F`, `%5C`, `%2E`); dot segments (`.` and `..`) are refused.
Absolute URLs, `//` and `/\` authorities and backslashes are refused, as are paths under `/invite` (which would loop)
and `/.cratis` (proxy endpoints), however they are spelled. An unsafe value is ignored: the flow lands where it does
without the claim, and AuthProxy logs a warning that never includes the value. The claim is signed by the invitation issuer, like `TenantClaim`.

## Shared configuration

All lobby-related settings live under `Cratis:AuthProxy:Invite:Lobby`:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Invite": {
        "Lobby": {
          "Frontend": { "BaseUrl": "http://lobby-service:3000/" },
          "Backend": { "BaseUrl": "http://lobby-service:8080/" },
          "Registration": { "BaseUrl": "http://lobby-service:3000/register" }
        }
      }
    }
  }
}
```

The `Lobby` object uses the standard [`Service`](../services.md) shape.

| Property | Type | Description |
|----------|------|-------------|
| `Frontend.BaseUrl` | `string` | URL used for lobby redirects after onboarding or when tenant resolution fails. |
| `Backend.BaseUrl` | `string` | Optional backend API URL for the lobby service. |
| `Registration.BaseUrl` | `string` | Optional URL used after `GET /register` completes successfully. |

## Lobby fallback

Tenant resolution runs before invite and registration handling.

When AuthProxy cannot resolve a tenant, a lobby frontend is configured, and
`Invite.RedirectToLobbyWhenTenantUnresolved` is `true`, it redirects the user to
`Lobby.Frontend.BaseUrl` unless the request is already an onboarding bootstrap path such as
`/invite/<token>` or `/register`.

`RedirectToLobbyWhenTenantUnresolved` defaults to `false`. Without it, a configured lobby does not change
the unresolved-tenant response: when `TenantResolutions` is non-empty, a signed-in user receives
`no-organization.html` with `403 Forbidden` and an anonymous caller receives `401 Unauthorized`.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Invite": {
        "RedirectToLobbyWhenTenantUnresolved": true,
        "Lobby": {
          "Frontend": { "BaseUrl": "http://lobby-service:3000/" }
        }
      }
    }
  }
}
```
