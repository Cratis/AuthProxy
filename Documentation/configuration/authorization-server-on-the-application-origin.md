---
title: "An Authorization Server on the Application Origin"
description: "Serve an OAuth authorization server such as Cratis Identity under its protocol paths on the same public origin as the application, so AuthProxy is the one sign-in."
---

# An Authorization Server on the Application Origin

Assistants, command-line tools and other OAuth clients need an authorization server that issues tokens. Cratis Identity is
one. It can sit behind AuthProxy on the **same public host as the application**, so people sign in once, at AuthProxy, with
any configured provider. The authorization server takes the signed-in person from the proxy (it verifies the
[signed forwarded identity](forwarded-identity-signing.md)) and does not offer a sign-in of its own.

A service has one `PathPrefix`, so each protocol path is its own service entry that points at the same server. The
application stays the default service:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Services": {
        "application": {
          "Default": true,
          "Backend": { "BaseUrl": "http://application:8080" },
          "Frontend": { "BaseUrl": "http://application:8080" }
        },
        "identity-authorize": {
          "PathPrefix": "/connect/authorize",
          "Frontend": { "BaseUrl": "http://identity:8080" },
          "Backend": { "BaseUrl": "http://identity:8080" }
        },
        "identity-token": {
          "PathPrefix": "/connect/token",
          "AnonymousPaths": [ "/connect/token" ],
          "Frontend": { "BaseUrl": "http://identity:8080" },
          "Backend": { "BaseUrl": "http://identity:8080" }
        },
        "identity-metadata": {
          "PathPrefix": "/.well-known/oauth-authorization-server",
          "AnonymousPaths": [ "/.well-known/oauth-authorization-server" ],
          "Frontend": { "BaseUrl": "http://identity:8080" },
          "Backend": { "BaseUrl": "http://identity:8080" }
        },
        "identity-discovery": {
          "PathPrefix": "/.well-known/openid-configuration",
          "AnonymousPaths": [ "/.well-known/openid-configuration" ],
          "Frontend": { "BaseUrl": "http://identity:8080" },
          "Backend": { "BaseUrl": "http://identity:8080" }
        },
        "identity-keys": {
          "PathPrefix": "/.well-known/jwks",
          "AnonymousPaths": [ "/.well-known/jwks" ],
          "Frontend": { "BaseUrl": "http://identity:8080" },
          "Backend": { "BaseUrl": "http://identity:8080" }
        }
      }
    }
  }
}
```

What each entry does:

| Path | Without a session | With a session |
| --- | --- | --- |
| `/connect/authorize` | AuthProxy signs the person in, then returns to the request | Forwarded with the signed identity |
| `/connect/token`, `/.well-known/*` | Forwarded; these are called by clients, not by a browser | Forwarded |
| Anything else | Behind the sign-in as before | As before |

Declare an endpoint anonymous only when clients call it without a browser session. A path next to an anonymous one stays
behind the sign-in, because `AnonymousPaths` match whole segments.

The `Scenarios/when_an_authorization_server_shares_the_application_origin` specifications run this layout through the
production host.

Keep the authorization server's own port reachable only from AuthProxy (a network policy), so nothing reaches it
without passing the proxy that signs the identity.
