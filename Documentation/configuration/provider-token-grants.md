---
title: "Provider Token Grants"
description: "Let an allow-listed service obtain a signed-in person's access token at an OAuth provider such as GitHub, to act as that person from work that has no browser request."
---

# Provider Token Grants

Some work has to act as the signed-in person at the identity provider itself, and it runs with no browser request in
flight: a background job syncing an issue or comment to GitHub so that GitHub shows the real author, for example.
Token forwarding (`AccessToken` on a service) cannot do that, because it only runs on a live proxied request.

Provider token grants are the opt-in back channel for it. AuthProxy keeps the refresh token the provider issued at
sign-in, server-side and encrypted, and an allow-listed service asks AuthProxy for a fresh access token for a subject.
The refresh token never leaves AuthProxy.

It is off by default and has two switches: a provider keeps tokens, and a service is allowed to ask for them.

## Keep tokens for a provider

Set `KeepTokens` on an OAuth provider:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OAuthProviders": [
          {
            "Name": "GitHub",
            "Type": "GitHub",
            "AuthorizationEndpoint": "https://github.com/login/oauth/authorize",
            "TokenEndpoint": "https://github.com/login/oauth/access_token",
            "UserInformationEndpoint": "https://api.github.com/user",
            "ClientId": "...",
            "ClientSecret": "...",
            "KeepTokens": true
          }
        ]
      }
    }
  }
}
```

For GitHub the sign-in must use a **GitHub App** with *expiring user tokens* enabled. Only those carry a refresh token.
A classic OAuth App issues a non-expiring token and no refresh token, so nothing is kept for it.

A session is stored when the person signs in, under the person's canonical subject (the `SubjectClaimType` of the
provider's `CanonicalIdentity`, `sub` by default). The newest session of a subject answers for it. The stored session
follows the normal session lifetime and is removed when the person signs out. Tokens live in the same distributed cache
as forwarded tokens, which is in memory unless you configure another one, so a restart drops them and a caller has to
treat "no token" as an ordinary outcome.

## Allow-list a service

```json
{
  "Cratis": {
    "AuthProxy": {
      "ProviderTokenGrants": {
        "Clients": [
          { "ClientId": "direct", "ClientSecret": "...", "Providers": [ "GitHub" ] }
        ]
      }
    }
  }
}
```

With no clients configured the endpoint does not exist. A client can only obtain tokens for the providers it is listed
for, and only for providers that keep tokens. Keep the secret in a secret store and inject it through the environment,
like any other client secret.

## Ask for a token

```http
POST /.cratis/provider-tokens
Content-Type: application/x-www-form-urlencoded

client_id=direct&client_secret=...&provider=GitHub&subject=42
```

| Status | Body | Meaning |
|--------|------|---------|
| `200` | `{ "access_token": "...", "token_type": "bearer" }` | The token. Use it straight away and do not store it. |
| `400` | `{ "error": "invalid_request" }` | A field is missing. |
| `401` | `{ "error": "invalid_client" }` | The client id or secret is wrong. |
| `403` | `{ "error": "access_denied" }` | The provider is unknown, keeps no tokens, or is not allowed for this client. |
| `404` | `{ "error": "no_token" }` | The subject has no live session holding a token. |
| `410` | `{ "error": "token_rejected" }` | The provider refused the refresh token (revoked or expired). The person has to sign in again. |
| `503` | `{ "error": "provider_unavailable" }` | The provider could not be reached. Retry later. |

Responses carry `Cache-Control: no-store`. The token is never logged. Each grant is logged with the client and the
provider, never the subject or the token.

The endpoint is on the public listener, so serve it only over TLS and keep the client secret long and random. Where you
can, restrict it to your cluster network at the ingress.
