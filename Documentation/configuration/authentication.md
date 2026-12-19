---
title: "Authentication"
description: "Configure AuthProxy authentication: OpenID Connect cookie sessions, JWT Bearer tokens, back-channel client credentials, and OAuth providers such as GitHub."
---

# Authentication

AuthProxy supports three authentication modes that can be active simultaneously:

- **Interactive browser sessions** – OpenID Connect (OIDC) with a cookie.
- **Machine-to-machine / API** – JWT Bearer tokens from an external identity provider.
- **Back-channel client credentials** – service-owned client credentials verified by the target service itself.

On protected routes, send one authentication type per request: a bearer token or the
AuthProxy session cookie, not both. AuthProxy selects authentication once for the request.
An invalid or expired presented token or session returns `401`; authentication does not
fall back to another type. A bearer token accompanied by the session cookie also returns
`401`, including on bearer routes. Clients using bearer authentication should omit the
AuthProxy session cookie. Failed session cookies are expired in the `401` response, including host-only
cookies. Local logout (`/.cratis/logout`), login selection, and provider sign-in remain reachable so the
browser can clear or replace its session. These recovery exceptions apply only to matched local login
and logout endpoints. Unmatched paths under AuthProxy's own `/.cratis/` endpoints (login, logout, providers, token, tenant
selection, link and on-behalf) are not forwarded to services; `/.cratis/me` retains its explicitly matched,
authenticated service identity route. Every other `/.cratis/` path, such as Arc's `/.cratis/queries` and
`/.cratis/commands`, belongs to the service behind the proxy and is forwarded to it.
Declared anonymous routes keep their existing behavior.
See the [browser migration guidance](../upgrading/selected-tenant-and-upstream-headers.md#authentication-selection-behavior-change).

---

## OIDC providers

Configure one or more OpenID Connect providers under `Cratis:AuthProxy:Authentication:OidcProviders`.

**Single provider** – the auth proxy challenges unauthenticated browser requests directly with that provider:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Microsoft",
            "Type": "Microsoft",
            "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>"
          }
        ]
      }
    }
  }
}
```

**Multiple providers** – the auth proxy redirects unauthenticated browser requests to a built-in
provider-selection page (`/.cratis/select-provider`) so the user can choose which provider to log in with:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Microsoft",
            "Type": "Microsoft",
            "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>",
            "Scopes": []
          },
          {
            "Name": "Google",
            "Type": "Google",
            "Authority": "https://accounts.google.com",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>",
            "Scopes": []
          }
        ]
      }
    }
  }
}
```

Each provider generates a dedicated login endpoint at `/.cratis/login/{scheme}`.
The scheme name is derived from the provider `Name` by lowercasing and replacing spaces with hyphens
(e.g. `"My Provider"` → `/.cratis/login/my-provider`).

Both behaviors above — the direct challenge and the selection page — apply to **browser navigations**.
A caller that is not navigating to a page is refused with `401` instead, so the rejection is visible to
a client that checks the status code. See [Unauthenticated responses](unauthenticated-responses.md).

### Tenant-aware authentication state

When authentication starts from a tenant-scoped request, AuthProxy stores tenant resolution metadata in the protected authentication `state` value:

- Tenant ID
- Tenant resolution strategy
- Strategy-specific metadata (for `SubHost`, the configured `ParentHost`)

On callback (`/signin-{scheme}`), AuthProxy reads this state and re-applies strategy behavior before finishing sign-in. For `SubHost`, AuthProxy reconstructs the tenant URL and redirects back to that tenant host.

Example flow:

1. Request arrives at `https://some-tenant.cratis.studio/`
2. AuthProxy resolves tenant `some-tenant` via `SubHost`
3. Challenge is sent with protected state containing tenant metadata
4. Provider redirects back to `https://auth.cratis.studio/signin-github?...&state=...`
5. AuthProxy restores tenant metadata from state
6. AuthProxy redirects to `https://some-tenant.cratis.studio/` (original return URL preserved)

This allows a common callback endpoint while still restoring tenant-specific behavior after sign-in.

### OidcProviderConfig properties

| Property | Type | Description |
| ---------- | ------ | ------------- |
| `Name` | `string` | Display name shown on the login selection page. |
| `Type` | `string` | Provider type hint (`Microsoft`, `Google`, or `Custom`). `Code` signs people in with a [code AuthProxy issues](code-sign-in.md) and needs no `Authority` or `ClientId`. `CratisIdentity` also applies the [Cratis Identity profile](#cratis-identity-profile). |
| `Authority` | `string` | OIDC authority URL. |
| `ClientId` | `string` | OAuth 2.0 client ID. |
| `ClientSecret` | `string` | OAuth 2.0 client secret. Leave empty when `ClientCredential` selects a certificate or federated credential. |
| `ClientCredential` | `object` | Optional certificate or federated credential used instead of `ClientSecret`. See [Client credentials](#client-credentials-certificates-and-federated-credentials). |
| `Scopes` | `string[]` | Additional scopes to request (beyond `openid`, `profile`, `email`). |
| `ResponseMode` | `string` | How the provider returns the authorization code: `Query` (default) or `FormPost`. See below. |
| `AuthorizationParameters` | `object` | Static parameters added to every authorization request to this provider. See [Gating a weaker provider](#gating-a-weaker-provider). |
| `RequireVerifiedEmail` | `bool` | Refuse the sign-in unless the principal carries exactly one e-mail address and the provider reports it as verified. Defaults to `false`. |
| `DenialResponse` | `string` | How a signed-in person whom the identity details of a service deny is answered: `Forbidden` (default) or `FailedSignIn`. See [Gating a weaker provider](#gating-a-weaker-provider). |
| `Session` | `object` | Optional [shorten-only browser-session policy](#per-provider-browser-session-lifetime). Omitted fields inherit the global policy. |

#### Response mode and the handshake cookies

The handshake only completes when the provider callback carries the correlation cookie, and that cookie is
`SameSite=Lax` — which a browser attaches to a top-level GET and withholds from a cross-site POST. The
default `Query` response mode therefore has the provider return the authorization code in a top-level GET
redirect, and the handshake cookies stay `Lax`.

Some providers mandate a form POST callback — Apple whenever the `name` or `email` scopes are requested.
Setting `ResponseMode` to `FormPost` opts that provider into it, which also switches that provider's
correlation and nonce cookies to `SameSite=None; Secure` — a cross-site POST only ever carries `None`
cookies, and `None` requires HTTPS. Do not choose `FormPost` for providers that support `Query`; it trades
away the `Lax` hardening for nothing.

#### Gating a weaker provider

Three optional settings let a provider that proves less than a full federated sign-in (an e-mail code, for
example) be admitted with care. All three are off by default, so a provider that sets none of them behaves
as before. Configuration is read at startup; changing it needs a restart.

- `AuthorizationParameters` adds static query parameters to the authorization request, such as
  `"connection": "email"` for Auth0. Parameters that AuthProxy owns (`client_id`, `scope`, `response_type`,
  `redirect_uri`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `response_mode`, `request`,
  `request_uri`, `max_age`, `id_token_hint`, and the client-assertion pair) are refused at startup. A
  configured `prompt` is replaced when a [fresh authentication](fresh-authentication.md) is required, and by
  an explicit `select_account=1` on one sign-in — see [Account hand-off](account-hand-off.md). These
  parameters apply to *every* sign-in with the provider, so they are the wrong place to steer one person to
  one account; use the per-request hint for that.
- `RequireVerifiedEmail` refuses the provider callback unless the principal has exactly one distinct e-mail
  address (claim `email`, or the configured canonical e-mail claim) and exactly one verification claim
  (`email_verified`, or the configured canonical claim) whose value is `true` — a JSON boolean or the text
  `true`, in any case. A refusal creates no session, completes no link or invitation, notifies nothing, and
  ends like any [failed sign-in](failed-sign-ins.md) with `reason=remote-failure`. The operator log records the
  cause without the address.
- `DenialResponse` set to `FailedSignIn` answers an identity denial like a failed sign-in instead of the
  forbidden page: the session ends, a navigating browser is sent to provider selection with
  `reason=remote-failure`, and any other caller receives `401`. It also applies when the person has no tenant
  and the deployment requires identity verification. It overrides `Session:TerminateOnIdentityDenial` for that
  provider and leaves other providers and on-behalf sessions unchanged.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Auth0",
            "Authority": "https://tenant.example.auth0.com",
            "ClientId": "client-id",
            "AuthorizationParameters": { "connection": "email" },
            "RequireVerifiedEmail": true,
            "DenialResponse": "FailedSignIn"
          }
        ]
      }
    }
  }
}
```

#### Steering one sign-in to one account

Static `AuthorizationParameters` shape every sign-in with a provider. They are therefore the wrong tool for
the case where *this* person, on *this* request, is meant to sign in as one particular account —
forcing `prompt=select_account` there puts a chooser in front of every returning user.

`GET /.cratis/login/{scheme}` takes that per request instead:

```text
GET /.cratis/login/google?returnUrl=%2Fdashboard&login_hint=person.one%40example.com&select_account=1
```

`login_hint` reaches an OpenID Connect provider as `login_hint` and a GitHub OAuth provider as `login`;
another OAuth provider receives nothing, because AuthProxy does not know its vocabulary. `select_account=1`
sends `prompt=select_account`. A malformed hint is answered `400` and no sign-in starts.

`prompt` is decided in this order, each step overriding the one before: the static
`AuthorizationParameters`, then the request's `login_hint`, then `select_account=1`, then a required
[fresh authentication](fresh-authentication.md), which always wins.

A hint only steers the provider — it is never trusted for identity, and never logged. To refuse a sign-in
that comes back as a different account, see [Account hand-off](account-hand-off.md).

#### Client credentials: certificates and federated credentials

By default AuthProxy authenticates to a provider's token endpoint with `ClientSecret`. Many organizations
disallow long-lived client secrets, and Microsoft recommends certificates or workload identity federation for
Microsoft Entra ID confidential clients. Set `ClientCredential` on the provider to authenticate with a
`client_assertion` ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)) instead. Leave `ClientSecret`
empty: AuthProxy refuses to start when both are configured.

AuthProxy presents the credential during authorization-code redemption at the provider's token endpoint and
in pushed authorization requests at the provider's PAR endpoint when the provider supports them. The credential loaders come from
[Microsoft.Identity.Web](https://github.com/AzureAD/microsoft-identity-web/wiki/Certificates),
so certificate stores, Key Vault, workload identity and managed identity behave as they do in any other
Microsoft.Identity.Web application.

| `Source` | Credential | Required properties |
| -------- | ---------- | ------------------- |
| `ClientSecret` | `ClientSecret` sent as `client_secret` (the default). | — |
| `CertificateFile` | A PKCS#12 (`.pfx`) file with the private key signs the assertion. | `CertificatePath`; `CertificatePassword` when the file has one. |
| `CertificateStore` | A certificate found by thumbprint in a certificate store signs the assertion. | `CertificateThumbprint`; `CertificateStorePath` defaults to `CurrentUser/My`. |
| `KeyVaultCertificate` | A certificate downloaded from Azure Key Vault signs the assertion. | `KeyVaultUrl` (https), `KeyVaultCertificateName`. |
| `FederatedTokenFile` | A platform-issued federated token read from a file is the assertion (Kubernetes workload identity). | `TokenFilePath`, or the `AZURE_FEDERATED_TOKEN_FILE` environment variable. |
| `ManagedIdentity` | An Azure managed identity token for the token-exchange audience is the assertion. | None. `ManagedIdentityClientId` selects a user-assigned identity. |

A certificate assertion is a short-lived JWT signed with `RS256` (RSA keys), or `ES256`, `ES384` or `ES512`
(ECDSA P-256, P-384 or P-521 keys respectively). Its issuer and subject are `ClientId`, its audience is the
provider's token endpoint, and its header carries the certificate thumbprint (`x5t`). Upload the
certificate's public part to the app registration. AuthProxy loads a certificate once and loads it again
after it expires. For `CertificateFile` or `KeyVaultCertificate`, put the renewed certificate in the same
file or vault entry before the old one expires, or restart AuthProxy to pick it up straight away. If the
replacement is still expired, sign-in fails and AuthProxy retries loading at most once per minute.
For `CertificateStore`, renewal changes the thumbprint: update `CertificateThumbprint` to the new
certificate's thumbprint and restart AuthProxy.

`KeyVaultCertificate` authenticates to Key Vault with the default Azure credential chain. Set
`ManagedIdentityClientId` (or `AZURE_CLIENT_ID`) to use a user-assigned managed identity. The identity needs
both certificate-get and secret-get permissions (for example, the Key Vault Certificate User and Key Vault
Secrets User roles), because the loader reads the certificate and the secret containing its private key.
The certificate must have an exportable private key; a non-exportable Key Vault certificate cannot sign
client assertions in AuthProxy.

`FederatedTokenFile` and `ManagedIdentity` need a federated identity credential on the app registration
that trusts the platform issuer: the cluster's OIDC issuer and service account for workload identity, or the
managed identity. `ManagedIdentity` requests its token for `api://AzureADTokenExchange` (or the national-cloud
equivalent resolved from `Authority`). Set `TokenExchangeAudience` to override it.

**Certificate from Key Vault:**

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Microsoft",
            "Type": "Microsoft",
            "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "ClientId": "<client-id>",
            "ClientCredential": {
              "Source": "KeyVaultCertificate",
              "KeyVaultUrl": "https://<vault-name>.vault.azure.net",
              "KeyVaultCertificateName": "authproxy-client"
            }
          }
        ]
      }
    }
  }
}
```

**Managed identity on Azure Container Apps or App Service:**

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Microsoft",
            "Type": "Microsoft",
            "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "ClientId": "<client-id>",
            "ClientCredential": {
              "Source": "ManagedIdentity",
              "ManagedIdentityClientId": "<user-assigned-identity-client-id>"
            }
          }
        ]
      }
    }
  }
}
```

With environment variables, the same settings are
`Cratis__AuthProxy__Authentication__OidcProviders__0__ClientCredential__Source=ManagedIdentity` and so on.

If the credential cannot be loaded or produces no assertion during authorization-code redemption, the
sign-in is handled as a [failed sign-in](failed-sign-ins.md). AuthProxy logs credential-loading and
assertion-provider errors with the provider and credential source. A credential failure during a pushed
authorization request happens while starting the sign-in challenge, outside the callback's failed-sign-in
handling, and returns an HTTP 500 response instead. OAuth 2.0 providers (below) still authenticate with
`ClientSecret` only.

#### Cratis Identity profile

Set `Type` to `CratisIdentity` to sign people in through a Cratis Identity realm with a ready-made
configuration. The profile is opt-in and changes nothing for providers of any other type.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Cratis Identity",
            "Type": "CratisIdentity",
            "Authority": "https://<identity-host>/<realm>",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>"
          }
        ]
      }
    }
  }
}
```

A Cratis Identity provider:

- signs in with the authorization-code flow and PKCE, as a confidential client. Use `ClientSecret` or a
  certificate or federated `ClientCredential`.
- reads its endpoints from the realm's discovery document, and refuses the document unless its `issuer` is
  the configured `Authority`.
- requests only the `openid` and `profile` scopes, plus any you list in `Scopes`. It does not request
  `email`.
- maps the account's `sub` claim to the [canonical identity](#canonical-federated-identity) claims, with the
  provider's scheme as the provider key. Configure `CanonicalIdentity` yourself to change this; give each
  Cratis Identity provider a distinct provider key when you configure more than one. The default key comes
  from the provider's scheme, so renaming the provider changes every user's canonical identity; set
  `CanonicalIdentity` explicitly to keep the key stable.
- signs out through the realm's discovered `end_session_endpoint`, sending the `id_token_hint`.

AuthProxy refuses to start when a Cratis Identity provider has no absolute `Authority`, uses an `http`
authority outside the `LocalDevelopment` deployment profile, has no `ClientId`, or has neither a
`ClientSecret` nor a `ClientCredential`.

### Canonical federated identity

Provider registrations can opt into a stable, provider-aware account tuple. Without this section,
AuthProxy preserves its legacy claim-selection and payload behavior, except that the reserved
`urn:cratis:identity:*` namespace is always removed from fresh legacy callbacks before session storage.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "Microsoft Entra",
            "Type": "Microsoft",
            "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>",
            "CanonicalIdentity": {
              "ProviderKey": "entra-workforce",
              "SubjectClaimType": "oid"
            }
          }
        ]
      }
    }
  }
}
```

| Property | Applies to | Contract |
| ---------- | ------------ | ---------- |
| `InvitationCompletionEnabled` | OIDC and OAuth | Opts this provider into signed invitation completion. Defaults to `false`; ordinary sign-in remains available. Enable it for every provider that may complete an invitation. With `Invite.RequireVerifiedEmail` enabled, enable it only when the provider can produce the exact verified email evidence below. |
| `InvitationIdentityBindingCompletionEnabled` | OIDC and OAuth | Opts this provider into signed invitations already bound by the invitation issuer to an immutable provider subject. Defaults to `false`. This mode does not infer email ownership; enable it only for a tenant-scoped immutable subject and framework-validated issuer. |
| `ProviderKey` | OIDC and OAuth | Stable lowercase ASCII key, independent of display name and authentication scheme. Keys must be unique across configured providers. |
| `SubjectClaimType` | OIDC and OAuth | Exact claim type on the resulting authenticated `ClaimsPrincipal` that supplies the subject. Exactly one nonempty value is required, and the claim type must be outside the entire case-insensitive `urn:cratis:identity:*` namespace reserved for AuthProxy-authored metadata. There is no fallback to `sub`, name, username, or email. For OAuth user-info fields, map the raw JSON field to this principal claim with `ClaimMappings`. |
| `EmailClaimType` | OIDC and OAuth | Exact provider-derived claim used for a signed invitation attestation when `Invite.RequireVerifiedEmail` is enabled. Defaults to `email`; exactly one address-shaped value is then required during invitation completion. |
| `EmailVerifiedClaimType` | OIDC and OAuth | Exact provider-derived boolean claim proving ownership of `EmailClaimType`. Defaults to `email_verified`; only one value equal to `true` is accepted. |
| `AssuranceClaimType` | OIDC and OAuth | Exact provider-derived assurance claim. Defaults to `acr`; it must be present exactly once for invitation completion. |
| `Issuer` | OAuth only | Explicit absolute HTTPS issuer assigned to the authenticated user-info flow. OIDC providers must omit it because AuthProxy uses the issuer from the framework-validated OIDC token. |

An identity-bound invitation carries both `recipient_provider_key` and `recipient_identity_binding` in the signed
invitation capability. AuthProxy accepts only one exact 43-character base64url SHA-256 binding, restricts provider
selection to the exact canonical provider key, and completes only through a provider explicitly opted into
`InvitationIdentityBindingCompletionEnabled`. AuthProxy treats the binding as opaque: the invitation authority must
independently recompute and compare it from the attested provider key, validated issuer, and immutable subject.
For Microsoft Entra, use a tenant-specific authority and `SubjectClaimType=oid`; never substitute email,
`preferred_username`, or the mutable display name for the object identifier.

For OAuth, `SubjectClaimType` names the claim after the configured user-info claim actions have run, not
the raw JSON property returned by the provider. This complete example maps the raw user-info `id` field to
a principal `sub` claim and then selects that `sub` claim as the canonical subject:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "OAuthProviders": [
          {
            "Name": "GitHub Enterprise",
            "Type": "GitHub",
            "AuthorizationEndpoint": "https://github.example.com/login/oauth/authorize",
            "TokenEndpoint": "https://github.example.com/login/oauth/access_token",
            "UserInformationEndpoint": "https://github.example.com/api/user",
            "VerifiedEmailEndpoint": "https://github.example.com/api/user/emails",
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>",
            "Scopes": ["read:user", "user:email"],
            "ClaimMappings": {
              "sub": "id"
            },
            "CanonicalIdentity": {
              "ProviderKey": "github-workforce",
              "SubjectClaimType": "sub",
              "Issuer": "https://github.example.com"
            }
          }
        ]
      }
    }
  }
}
```

Given a user-info response such as `{ "id": 12345, "login": "octocat" }`, the mapping produces the
principal claim `sub=12345`; canonical resolution reads that resulting `sub` claim. Without the mapping,
setting `SubjectClaimType` to `sub` fails closed because no such principal claim exists.

For OAuth providers such as GitHub whose ordinary user-information response can omit private addresses, configure
`VerifiedEmailEndpoint`. AuthProxy calls it with the provider access token and accepts exactly one JSON-array entry
whose `primary` and `verified` properties are both `true` and whose `email` property is nonempty. It replaces any
ordinary user-information email with that verified value and writes the configured email-verification claim as
`true`. A malformed, ambiguous, missing, or non-success response establishes no invitation email evidence. Request
the provider scope needed by that endpoint (`user:email` for GitHub).

When a provider supplies no configured assurance claim, AuthProxy records the successfully completed protocol as
`oidc` or `oauth` in `AssuranceClaimType`. A provider-supplied value such as OIDC `acr` takes precedence. These values
describe authentication assurance only; they do not grant application roles or membership.

AuthProxy normalizes issuer scheme and host casing, removes a default port and trailing slash, and rejects
userinfo, query strings, and fragments. Plain HTTP is accepted only for a loopback development issuer.
The stable account key is the complete `(providerKey, normalizedIssuer, subject)` tuple. A raw subject is
not globally unique: two providers can issue the same value, and some providers issue pairwise or
client-specific subjects that change when the client registration changes.

For Microsoft Entra workforce accounts, configure `SubjectClaimType` as `oid` when the tenant object ID is
the intended account identifier. Do not use `preferred_username`, `upn`, or email as a subject. Those values
are mutable and can be reassigned. For a provider where `sub` is the intended client-specific identifier,
configure `sub` explicitly.

After a fresh provider callback, AuthProxy removes case-insensitive collisions with its reserved claims and
adds exactly one AuthProxy-authored set:

- `urn:cratis:identity:provider-key`
- `urn:cratis:identity:issuer`
- `urn:cratis:identity:subject`

The canonical subject also becomes `ClientPrincipal.UserId` and therefore the
`x-ms-client-principal-id` value. Provider and issuer travel in the base64 client principal's claim list;
downstream Arc applications receive those claims even though Arc does not preserve the client principal's
`identityProvider` JSON property. The same tuple is posted by invitation exchange, credential linking, and
sign-in notification.

`x-ms-client-principal-id` is therefore the provider's raw subject value, not a globally unique account key.
Do not key cross-provider data or authorization by that header alone. Consumers that need the stable account
identity must use all three reserved canonical claims as the `(providerKey, normalizedIssuer, subject)` tuple.

#### Canonical session continuity

A successful canonical browser sign-in binds the authentication cookie to the static provider registration
that issued it. AuthProxy writes an opaque, versioned registration fingerprint into the protected
authentication ticket for a normal sign-in callback. A credential-link callback does not create or replace a
session, so it does not write this fingerprint.

AuthProxy recalculates the fingerprint whenever it validates the cookie. The user must authenticate again if
any of these registration inputs changed:

- Provider protocol (`OIDC` or `OAuth`) or derived authentication scheme
- Canonical `ProviderKey` or `SubjectClaimType`
- Configured client ID or the effective client ID on the named authentication handler
- For OIDC, `Authority` or the effective `MetadataAddress`
- For OAuth, the normalized configured canonical `Issuer`; both the configured provider value and the
  effective named-handler value for `AuthorizationEndpoint`, `TokenEndpoint`, and `UserInformationEndpoint`;
  every configured `ClaimMappings` key/value pair; and both configured and effective authorization parameters.
  Collection order does not affect the fingerprint.

The fingerprint contains no subject, email, claims, tokens, client secret, or other PII or secret input. It is
an internal continuity marker, not an account identifier and not a claim forwarded to downstream services.

OIDC issuers are different from static registration. AuthProxy records the issuer from the framework-validated
token in each canonical session, but does not include that runtime issuer in the registration fingerprint. An
unchanged multi-tenant OIDC registration can therefore accept sessions whose validated issuers differ by tenant.
For OAuth, there is no validated ID-token issuer: the explicit canonical `Issuer` is static configuration, is
checked again during cookie validation, and changing it forces reauthentication.

The backward-compatibility carve-out applies only to a true legacy cookie: it has neither a claim in the
case-insensitive `urn:cratis:identity:*` namespace nor a canonical registration fingerprint, and its recorded
authentication scheme does not currently resolve to a canonical provider. AuthProxy accepts that cookie without
applying canonical continuity. If a marker-free cookie's recorded scheme now resolves to a canonical provider,
AuthProxy rejects it and signs out the cookie session so the user establishes the canonical tuple through a fresh
provider callback. A cookie that carries either canonical marker is likewise rejected and signed out when its
canonical tuple or fingerprint is missing, malformed, or mismatched.

Canonical identity proves provider authentication metadata only. Applications still decide membership,
roles, scopes, and authorization. AuthProxy identity headers are authenticated by deployment topology, not
by a per-request signature: prevent clients from reaching downstream services directly. Before forwarding any
request, AuthProxy removes all inbound `x-ms-client-principal`, `x-ms-client-principal-id`, and
`x-ms-client-principal-name` values. It writes exact trusted replacements only when it has an authenticated
principal, so an unauthenticated caller cannot smuggle identity headers downstream.

---

## OAuth 2.0 providers

Not every provider publishes an OpenID Connect discovery document. GitHub is the common one that does not,
so it is configured under `Cratis:AuthProxy:Authentication:OAuthProviders` with its endpoints named
explicitly instead of discovered from an authority:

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
            "ClientId": "<client-id>",
            "ClientSecret": "<client-secret>",
            "Scopes": [ "read:user", "user:email" ],
            "ClaimMappings": {
              "sub": "id",
              "name": "name",
              "preferred_username": "login",
              "email": "email"
            },
            "AuthorizationParameters": {
              "prompt": "select_account"
            }
          }
        ]
      }
    }
  }
}
```

OAuth providers sit alongside OIDC providers in every other respect: they appear on the
provider-selection page, they get a login endpoint at `/.cratis/login/{scheme}`, and the count of both
together decides whether an unauthenticated browser is challenged directly or offered a choice.

`ClaimMappings` is what turns the provider's user-info JSON into claims — the key is the claim type to
create, the value is the field to read it from. The mapping above produces the claims AuthProxy reads when
it builds the forwarded principal.

`AuthorizationParameters` adds provider-specific, static values to each authorization request. The example
asks GitHub to show account selection instead of silently reusing the active provider session. Keep request
policy here rather than appending it to `AuthorizationEndpoint`, so the endpoint remains the provider endpoint.
AuthProxy rejects keys owned by the OAuth handler, case-insensitively: `client_id`, `scope`, `response_type`,
`redirect_uri`, `state`, `code_challenge`, and `code_challenge_method`. This preserves the framework-generated
callback, correlation state, and PKCE values.

> [!NOTE]
> OAuth 2.0 has no standard end-session endpoint, so signing out of an OAuth-established session clears
> the local session only — the user stays signed in at the provider. See [Logout](logout.md).

### OAuthProviderConfig properties

| Property | Type | Description |
| ---------- | ------ | ------------- |
| `Name` | `string` | Display name shown on the login selection page, and the source of the scheme name. |
| `Type` | `string` | Provider brand (`GitHub`, `Microsoft`, `Google`, `Apple`, or `Custom`). Picks the logo, and for GitHub also enables [organization and team claims](authorization.md#github-organizations-and-teams). |
| `AuthorizationEndpoint` | `string` | The OAuth 2.0 authorization endpoint URL. |
| `TokenEndpoint` | `string` | The OAuth 2.0 token endpoint URL. |
| `UserInformationEndpoint` | `string` | The user-information (profile) API endpoint URL. |
| `ClientId` | `string` | OAuth 2.0 client ID. |
| `ClientSecret` | `string` | OAuth 2.0 client secret. |
| `Scopes` | `string[]` | Scopes to request. Adding `read:org` to a GitHub provider also adds organization and team claims to the session. |
| `ClaimMappings` | `object` | Claim type → user-info JSON field name. |
| `Session` | `object` | Optional [shorten-only browser-session policy](#per-provider-browser-session-lifetime), with the same `Lifetime` and `SlidingExpiration` fields as OIDC providers. |
| `AuthorizationParameters` | `object` | Static authorization-request parameter → value. Framework-owned OAuth parameters are rejected at startup. |

Configuring a provider decides *who can sign in*, which on a public provider is everybody. To decide who
may then get through, see [Authorization](authorization.md).

---

## Response header size behind an ingress

A sign-in callback can set several cookies at once: the session cookie, expiry headers for this attempt's
sign-in and invitation cookies, and expiry headers that clear leftover cookies from earlier attempts. The readable
identity cookie, the identity authorization cache and the tenant cookies are set on later requests, not on the
callback. Together the callback's cookies can pass the default response header buffer of a reverse proxy. ingress-nginx
answers `502` with "upstream sent too big header while reading response header from upstream" at its default
`proxy-buffer-size` of 4k, and the browser keeps failing the same way until its cookies are cleared.

- AuthProxy clears leftover sign-in cookies from earlier attempts a bounded amount per response, so retries cannot
  grow the callback's headers; the rest expire within an hour.
- AuthProxy keeps the provider's access and refresh tokens out of the session cookie for OIDC and OAuth providers alike.
- AuthProxy logs a warning when the `Set-Cookie` headers on a response total more than 3.5 KB. It lists each cookie
  by name and header size, never its value, so you can see which cookie is large and size the buffer to match.
- Set `proxy-buffer-size: "16k"` in the ingress-nginx controller ConfigMap, or the matching per-Ingress annotation
  `nginx.ingress.kubernetes.io/proxy-buffer-size: "16k"`, so a callback that sets many cookies still fits.

## Session lifetime and re-validation

Interactive browser sessions are cookie-based, and every cookie AuthProxy issues for identity or tenant
context is **session-scoped or short-lived** — closing the browser ends them. On top of that,
`Cratis:AuthProxy:Session` bounds what a browser session that never closes may keep:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Session": {
        "Lifetime": "12:00:00",
        "SlidingExpiration": false,
        "CookieName": ".Cratis.AuthProxy.Auth.v2",
        "CookieDomain": "",
        "TerminateOnIdentityDenial": false,
        "EmitIdentityDetailsCookie": true,
        "IdentityRevalidationInterval": "00:10:00",
        "TenantRevalidationInterval": "00:10:00"
      }
    }
  }
}
```

| Property | Default | Description |
| ---------- | --------- | ------------- |
| `Lifetime` | `12:00:00` | Absolute lifetime of the authentication ticket. When it elapses the user must re-authenticate with the identity provider, even in a browser session that never closed. |
| `SlidingExpiration` | `false` | Whether activity extends the ticket lifetime. Disabled by default so `Lifetime` is a hard bound. |
| `CookieName` | `.Cratis.AuthProxy.Auth.v2` | Name of the session cookie. Set it to keep two AuthProxy deployments under one parent domain from reading each other's sessions, or to retire an old cookie. Changing it signs users out once. It has to be a valid cookie name, and the `__Host-` prefix is refused when `CookieDomain` is set. |
| `CookieDomain` | `""` (host-only) | Domain the session cookie is scoped to, for example `.example.com`, so one sign-in is honored on every host under it. Empty keeps today's host-only cookie. See [One proxy, several hosts](one-proxy-several-hosts.md). |
| `TerminateOnIdentityDenial` | `false` | Whether an identity-verification denial ends the local AuthProxy session before serving the forbidden response. This signs out of AuthProxy and clears its session cookies; it does not log the caller out of the external identity provider. For a provider that sets `DenialResponse` to `FailedSignIn` the session always ends, independent of this setting. |
| `EmitIdentityDetailsCookie` | `true` | Whether AuthProxy writes the readable `.cratis-identity` cookie. Set `false` once every frontend reads identity from `/.cratis/me`; AuthProxy then stops writing it and expires any copy a browser still sends. Verification and the sealed authorization record are unaffected. |
| `IdentityRevalidationInterval` | `00:10:00` | How long a resolved authorization is remembered before the identity details — and the authorization they represent — are re-resolved against the services. Zero or negative means no bound: with any Required service (the default) no authorization record is written; when every participating service is BestEffort it falls back to ten minutes. The independent in-memory result cache still applies. |
| `TenantRevalidationInterval` | `00:10:00` | How long a tenant selected through the [tenant-selection flow](tenant-selection.md) is trusted before it is re-validated against `TenantsEndpoint`, so revoked tenant access takes effect without per-request backend calls. Zero or negative trusts a signed selection until it changes; a selection written by an earlier version is still confirmed against `TenantsEndpoint` once. |

The authentication cookie itself carries no persistent `Expires` — the browser drops it when the session
ends — and is `HttpOnly`, `SameSite=Lax`, and marked `Secure` whenever the site is served over HTTPS. It
belongs to the one host that issued it unless you set `CookieDomain`.

### Per-provider browser-session lifetime

Use a custom OIDC provider's optional `Session` block to shorten browser sessions authenticated with
an e-mail one-time code. This configuration excerpt keeps the stronger Entra provider on the global
12-hour sliding lifetime and gives the custom provider a one-hour hard cap:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Session": { "Lifetime": "12:00:00", "SlidingExpiration": true },
      "Authentication": {
        "OidcProviders": [
          {
            "Name": "EntraID",
            "Authority": "https://login.microsoftonline.com/your-tenant-id/v2.0",
            "ClientId": "your-entra-client-id",
            "ClientSecret": "your-entra-client-secret"
          },
          {
            "Name": "Custom",
            "Type": "Custom",
            "Authority": "https://id.example.com",
            "ClientId": "your-custom-client-id",
            "ClientSecret": "your-custom-client-secret",
            "Session": { "Lifetime": "01:00:00", "SlidingExpiration": false }
          }
        ]
      }
    }
  }
}
```

Global `SlidingExpiration: true` permits renewal for Entra, while the custom provider's
`SlidingExpiration: false` prevents activity from renewing its one-hour session.

The same `Session` block works on an `OAuthProviders` entry. For environment-variable configuration,
including Aspire's `WithEnvironment`, the second OIDC provider's lifetime key is
`Cratis__AuthProxy__Authentication__OidcProviders__1__Session__Lifetime` with value `01:00:00`.

| Provider `Session` property | Type | Default and constraints |
| ---------------------------- | ------ | ----------------------- |
| `Lifetime` | nullable `TimeSpan` | Null or omitted inherits the global lifetime. A configured value must be positive and no longer than the global lifetime; otherwise startup fails. Correct or remove that provider's value to start. A non-positive global lifetime uses its existing 12-hour fallback. |
| `SlidingExpiration` | nullable `bool` | Null or omitted inherits the global setting. `false` disables renewal for this provider. `true` only permits renewal when global sliding expiration is also enabled. |

Omitting the block preserves existing behavior. Provider settings can only shorten the global
policy; they cannot extend its lifetime or enable globally disabled sliding expiration. Use
`SlidingExpiration: false` for a hard cap. An earlier expiry already supplied by the provider is
preserved. The cookie remains session-scoped, without a persistent browser expiration, and its
HttpOnly, SameSite, Secure, name, and domain settings are unchanged.

Values come only from deployment configuration, never from provider claims, headers, query
parameters, or token contents. OIDC refresh-token retention follows the issued cookie's fixed
deadline or shorter sliding span, including refresh-token rotation; OAuth token capture is unchanged.

The policy applies on a new sign-in or reauthentication through that provider. Linking a second
identity does not change the primary session's policy. It does not affect bearer tokens or PATs.

Existing sessions keep their issued policy until they expire or the user signs in again; changing a
provider's settings does not rewrite their cookies or token sessions. The global ceiling still limits
token-retention rewrites.

The provider and browser-session start time are not forwarded to the backend; AuthProxy enforces
the cap, so the backend does not need to check session age. A shorter session is not proof of recent
authentication: use [fresh-authentication rules](fresh-authentication.md) for sensitive operations.

### Sharing the session across hosts

`CookieDomain` scopes the cookie to a parent domain so that one sign-in is honored on every host under it.
Use the narrowest domain that covers the hosts in `Services:<name>:Hosts`: the cookie also goes to hosts
that are not behind AuthProxy. AuthProxy refuses to start when a declared host is outside the domain, when
the domain is an IP address, a top-level domain, a wildcard or carries a port, and when a tenant resolution
uses the [`SubHost` strategy](tenancy.md#subhost-strategy-options). It warns when `AllowedHosts` accepts every
host. Browsers that still hold an earlier host-only cookie have it deleted on sign-in and sign-out. The full
walk-through, including the single callback host `SignIn:CallbackHost`, is in
[One proxy, several hosts](one-proxy-several-hosts.md).
Re-validation is cached in memory per instance, so within an interval no extra backend calls are made;
when the interval lapses, a single backend round-trip refreshes the cached identity or tenant context.

### The two identity cookies

The resolved identity is written to two cookies, and the split is a security boundary rather than an
implementation detail:

| Cookie | Readable by script | Contents | Role |
|--------|--------------------|----------|------|
| `.cratis-identity` | Yes | Base64 JSON: the user id and name, the session's roles (the provider's roles plus `anonymous` and `authenticated`) and the `details` merged from the services' `/.cratis/me` answers. Roles a service answers are not included, and neither are the roles [role authorities](services.md#role-authorities) grant | Lets a frontend render the signed-in user without a round-trip. **Never** treated by AuthProxy as evidence of anything. |
| `.cratis-identity-authorization` | No (`HttpOnly`) | A sealed, unforgeable record, with a digest of the roles [role authorities](services.md#role-authorities) granted | Carries the authorization decision that is allowed to skip the `/.cratis/me` call on later requests. The roles themselves stay on the server. |

Because `.cratis-identity` is deliberately script-readable, anything a client can write must not decide
authorization — so the decision lives in the sealed cookie instead. It is protected with ASP.NET data
protection and bound to the user and tenant it was issued for, and its expiry is carried *inside* the
sealed value rather than left to the cookie's `Max-Age`, which a non-browser client is free to ignore. A
record that cannot be unsealed (for example after a data-protection key rotation) is not a failure: the
caller is simply re-authorized against the services.

A readable identity that names a different user or display name, or cannot be read within the cookie-size
limit, also prevents sealed-record reuse. AuthProxy resolves identity again for the current caller and
rewrites the readable cookie. A missing or empty readable cookie does not prevent reuse. This display-state
check can only force more checking; it never grants authorization or skips required verification.

#### Turning the readable cookie off

Set `Session:EmitIdentityDetailsCookie` to `false` to stop writing `.cratis-identity`. Only the sealed
`.cratis-identity-authorization` cookie is written, and any readable copy a request still carries is
expired. A missing readable cookie keeps sealed-record reuse. A legacy copy naming another user still forces
one re-resolution and is then expired.

Frontends on Arc 22.46 or later read identity from `/.cratis/me`; see the
[Arc migration guide](https://github.com/Cratis/Arc/blob/main/Documentation/backend/csharp/identity/migrating-from-the-identity-cookie.md).
Arc's frontend still falls back to the cookie when `/.cratis/me` answers `404`, so do not enable the
setting while any frontend sharing the session depends on that fallback.

AuthProxy still reads unexpired version-one authorization records issued for legacy identities. That legacy
format separated the expiry, raw subject, and tenant with `|`, so compatibility is limited to presented legacy
subjects and tenant IDs that do not contain that delimiter. A delimiter-bearing value is rejected and the caller
is re-authorized. Current version-two records use structured fields and do not inherit this legacy restriction.

Deployments running more than one AuthProxy instance should configure a shared
[Data Protection key store](data-protection.md) so a record sealed by one instance can be read by the others; without it each
instance re-resolves identity for callers whose record it did not issue.

---

## Forwarded identity headers

Once a request is authenticated, AuthProxy tells the backend who is calling. It does that with identity
headers and both tenant headers, written on proxied requests and on `/.cratis/me` calls — and it strips any inbound copy
first, so a backend can treat them as proof rather than as a claim.

What is stripped is wider than what is written. Every inbound header whose name begins
`x-ms-client-principal` is removed whatever it ends in, so a header AuthProxy never writes but a backend
might read — `x-ms-client-principal-idp`, say — cannot be used to smuggle a claim. The tenant is removed
under both `x-cratis-tenant-id` and the legacy `Tenant-ID`, before and again after the proxy resolves its
own, so the only tenant a backend can receive is the one AuthProxy resolved. A request with no resolved
tenant reaches the backend with no tenant header at all. AuthProxy also strips known forwarded-identity
context headers, including `x-cratis-credential-kind`, `x-cratis-issuer` and `x-cratis-forwarded-token-sha256`
and older draft names, and treats underscore spellings of protected names as their hyphenated equivalents.

| Header | Carries | Encoding |
| -------- | --------- | ---------- |
| `x-ms-client-principal` | The full client principal as base64-encoded JSON | Always base64, so always US-ASCII |
| `x-ms-client-principal-id` | The provider-local subject | Verbatim, or RFC 8187 — no sibling announces which |
| `x-ms-client-principal-name` | The display name (`userDetails`) | Verbatim, or RFC 8187 when it cannot travel verbatim |
| `x-ms-client-principal-name*` | The RFC 8187 form of the display name | Present **exactly** when the plain header carries an encoded value |
| `x-cratis-tenant-id` | The resolved tenant | Verbatim, or RFC 8187 — no sibling announces which |
| `Tenant-ID` | The same resolved tenant; forwarding deprecated until a future major release | Same as `x-cratis-tenant-id` |

### Every header value is US-ASCII

A display name is whatever the identity provider says it is, and providers say things like
`Søren Wærstad`, `Ольга Иванова`, `田中太郎`. An HTTP header field is octets, and .NET refuses to write a
character above `U+007F` to one — it throws before a byte reaches the socket. So a name outside US-ASCII
did not arrive garbled at the backend; the proxied request failed at the gateway and the identity-endpoint
call failed silently, and the person could not use the application at all.

AuthProxy now guarantees that every value it writes is printable US-ASCII. A value that already is one —
and that could not be mistaken for an encoded one, see below — is sent **byte for byte unchanged**, so if
your users' names are ASCII nothing about the wire format changes and no extra header appears. Anything
else is sent as an [RFC 8187](https://www.rfc-editor.org/rfc/rfc8187) `ext-value`: percent-encoded UTF-8
behind a self-describing `UTF-8''` prefix.

```http
x-ms-client-principal-name: UTF-8''S%C3%B8ren%20W%C3%A6rstad
x-ms-client-principal-name*: UTF-8''S%C3%B8ren%20W%C3%A6rstad
```

The starred sibling is the same idiom `Content-Disposition` uses to pair `filename` with `filename*`
(RFC 6266 §4.3). Its **presence is the signal**: when `x-ms-client-principal-name*` is there, the plain
header carries an encoded value; when it is absent, the plain header is the name verbatim. The plain
header is always populated either way, so a backend that gates on the three headers being present keeps
working untouched.

Because the encoder emits only RFC 8187 `attr-char` octets, an encoded value can never contain `CR`, `LF`
or `NUL`. That alone is not the whole guarantee, though, because a consumer that *decodes* can reconstruct
whatever the encoding hid. A name a person chose to write as `UTF-8''victim%0D%0AX-Admin:%20true` is
printable US-ASCII from end to end, so it would travel verbatim — and a backend that decided to decode
because the value *looked* encoded would get a carriage return, a line feed and a header of the caller's
choosing back out of it.

So the rule is not "encode what ASCII cannot carry", it is **encode anything that could be mistaken for an
encoded value**. A value beginning with `UTF-8''` is itself encoded, however ordinary the rest of it is,
and the sibling header is emitted for it. Decoding it returns the literal name the person typed. The
guarantee that follows is precise:

> Decode exactly the values the sibling header announces, exactly once, and no identity value can put `CR`,
> `LF` or `NUL` into a header on your side.

No realistic display name begins with `UTF-8''`, so nothing about ordinary traffic changes.

> [!IMPORTANT]
> The sibling header exists only for `x-ms-client-principal-name`. `x-ms-client-principal-id` and
> `x-cratis-tenant-id` go through the same encoder — a value outside US-ASCII on either is sent as an `ext-value` —
> but nothing announces it, so for those two headers the `UTF-8''` prefix is the only signal there is. That
> is deliberate: a subject and a tenant identifier are values your identity provider and your configuration
> issue, not values a person types, so treat them as opaque and forward them rather than decoding them. If
> you do decode one, decode it once and treat the result as data, never as a header.

### `x-ms-client-principal` is the canonical value

The base64 principal is the source of truth for identity. Its `userDetails` property is the exact
original name — every code point, no encoding, no normalization — because base64 was never subject to the
ASCII limit in the first place.

Read `userDetails` when you need the name itself. Read `x-ms-client-principal-name` when you want a
convenient header and can either accept the encoded form or decode it. Cratis Arc already takes the first
route: its Microsoft Identity Platform handler builds the user from the base64 principal, so an
Arc backend behind AuthProxy sees exact Unicode names with no changes on its side.

```csharp
// Decoding the header form yourself, when you are not on Arc.
// Gate on the sibling header, never on the prefix: the sibling is what AuthProxy states, and the
// prefix is only what the value looks like. A name a person typed as "UTF-8''..." looks encoded
// and is not, and decoding it because it looked encoded is how a display name becomes a header.
var name = request.Headers["x-ms-client-principal-name"].ToString();
if (request.Headers.ContainsKey("x-ms-client-principal-name*"))
{
    name = Uri.UnescapeDataString(name["UTF-8''".Length..]);
}
```

Decode once, and once only. The result is the person's name, and a name is data — put it in a model, a
log field or a response body, never back into a header.

---

## JWT Bearer (API)

For machine-to-machine calls, configure a JWT Bearer handler:

```json
{
  "Cratis": {
    "AuthProxy": {
      "Authentication": {
        "JwtBearer": {
          "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
          "Audience": "<api-audience>"
        }
      }
    }
  }
}
```

The handler applies to every path, but a token from an issuer configured on a
[bearer route](#bearer-routes-access-tokens-from-an-authorization-server) never reaches it: such a token is refused
on every path outside its bearer routes.

### Bind external tokens to a tenant

For a multi-tenant deployment, require the validated JWT to establish its tenant independently of request
routing. Add `ExternalTokenTenantBinding` beside `JwtBearer` under `Cratis:AuthProxy:Authentication`:

```json
{
  "ExternalTokenTenantBinding": {
    "Require": true,
    "TenantClaimType": "tid",
    "TenantMapping": {
      "external-directory-a": "tenant-a"
    }
  }
}
```

`TenantClaimType` defaults to `tid` and names the raw token claim before JWT inbound claim-name mapping.
The token must contain exactly one value for that exact claim type. Missing, repeated, empty or unusable
values fail authentication with 401. With a nonempty `TenantMapping`, only exact, case-sensitive keys are
accepted; unknown values are refused, not used as tenant IDs. With an empty mapping, the claim value is the
AuthProxy tenant ID. Values are never trimmed. The resolved ID must be 1–256 ASCII letters, digits or
`-._~`, and cannot be `.` or `..`.

After authentication, a conflict with any resolved Host, SubHost or configured Route tenant, or with the
effective tenant, returns 403 before forwarding. Tenant ID comparison follows AuthProxy's existing
case-insensitive rule. Headers and unconfigured path segments cannot supply a missing credential tenant.
A bound token does not use the browser tenant chooser or call its membership endpoint; attempts to select a
tenant return 403. This setting does not configure request tenant resolution itself.

`Require` defaults to `false`, preserving existing JWT behavior. A configured JWT Bearer handler without this
opt-in emits a startup warning. Enabling it without `JwtBearer`, with an empty claim type, or with an unusable
mapping target fails startup validation. It applies only to the general JWT Bearer handler: browser sessions,
AuthProxy client-credentials tokens and bearer-route tokens keep their existing validation rules.

---

## Bearer routes: access tokens from an authorization server

A service can declare [bearer routes](services.md#bearer-routes): path prefixes such as `/mcp` or `/v1` that are
authenticated by an access token from an external authorization server — for example Cratis Identity — rather
than by a browser session. AuthProxy remains an edge and relying party: it validates the token and forwards the
request with the same trusted headers a browser session gets.

For opted-in external issuers, [Identity token exchange](token-exchange.md) obtains a tenant-bound local token before bearer-route validation.

### Validation

The configuration keys for an issuer's signing-key policies follow the issuer list, for example
`Cratis:AuthProxy:Services:reports:BearerRoutes:0:Issuers:0:RestrictKeyOrigin` and
`Cratis:AuthProxy:Services:reports:BearerRoutes:0:Issuers:0:RequireStrongKeys`. `TrustedKeyOrigin` is a sibling setting.

A token is accepted only when all of these hold:

- It is a signed JWT (JWS); encrypted tokens and `alg: none` are refused. The algorithm is `RS256` or `ES256`.
- Its `iss` is exactly one of the route's issuers.
- Its signature verifies against a key in the issuer's JWKS. The metadata document (RFC 8414, or OpenID Connect
  discovery) must name exactly the configured issuer before AuthProxy reads the keys. The advertised `jwks_uri`
  must be absolute and free of user information and fragment. Set `RestrictKeyOrigin` to `true` on each issuer
  to accept keys only from the metadata address's origin (scheme, host and effective port) or that issuer's optional
  `TrustedKeyOrigin`. `RestrictKeyOrigin` defaults to `false`: AuthProxy warns about a key origin outside that policy
  but does not refuse it on origin grounds. Review these warnings, confirm each provider's published `jwks_uri`, and
  enable the restriction. Set `TrustedKeyOrigin` only when a provider intentionally publishes keys on a different
  origin, such as `https://keys.example.com` (scheme, host and optional port; no path, wildcard, query, fragment or
  user information; plain HTTP only for a loopback development issuer). An invalid `TrustedKeyOrigin` makes the
  route unusable. `RequireStrongKeys` also defaults to `false`: AuthProxy keeps keys compatible with its token
  validation policy and warns about keys the stricter policy would refuse. Review the warnings, rotate or correct
  affected keys, then enable `RequireStrongKeys`. When enabled, RSA public keys need a modulus of at least 2048
  bits, and their decoded modulus and exponent are limited to 1024 and 8 bytes respectively. EC keys must use
  P-256. A supplied JWK `alg` must be `RS256` for RSA or `ES256` for EC. A supplied `x5c` certificate must be
  parseable and match the published public key. The JWT algorithm allowlist is unchanged with either setting.
  AuthProxy skips unusable entries individually. If the key address is refused or no usable keys remain, AuthProxy
  logs a warning and keeps the last trusted keys. Both reads require HTTPS except for issuers configured with a
  loopback HTTP issuer URL. With `RestrictKeyOrigin` off, those development issuers can still read keys from a
  non-loopback HTTP address, with a warning. Neither read follows redirects, and each response is limited to
  64 KiB and 10 seconds. Signing keys are cached and refreshed periodically,
  and a token naming an unknown key triggers a refresh at most every 30 seconds per issuer, so key rotation needs
  no restart. An allowed refresh completes before validation is retried in the same request. Known-key lookups
  use cached keys without waiting for retrieval; due automatic refreshes and their retries run in the background.
  A failed refresh
  keeps the last trusted keys in use and backs off retrieval for 30 seconds, including before the first success.
  Metadata naming another issuer is never trusted. When no trusted keys have been retrieved, tokens are refused
  with `503`, not as invalid.
- Its `typ` header is an access-token type: the issuer's `TokenTypes`, `at+jwt` or `application/at+jwt` by
  default.
- Its `aud` names one of the route's audiences. If the route sets `RequireSingleAudience` to `true`, the
  token must name exactly one audience; the route can still configure multiple accepted audiences.
- It has an `exp`, and it is within its lifetime allowing the route's clock skew (30 seconds by default).
- It carries every scope the route requires, a single `sub`, and a single usable tenant.

Then the deployment's [claim requirements](authorization.md) apply — the proxy-wide `Authorization` section and
the route's service's own — to the principal after the route's `ClaimMappings`, exactly as they apply to a
browser session, together with the route's own `RequiredClaims`. A route that sets
`IgnoreDeploymentRequiredClaims` is held to its own requirements only, for a deployment whose requirements name a
claim the issuer does not mint; AuthProxy logs a warning at startup for it. Role claims are dropped from the token
first, so a requirement on a role can never be met by a bearer token. A mapping replaces every case variant of
its target. Mapped `sub`, `preferred_username` and `name` must each have one usable source value; multiple values
refuse the token. Mapping into the route's tenant claim, or declaring targets differing only by case, is refused
at startup.

### Optional DPoP proofs

OAuth-only routes can opt into [DPoP proof verification](dpop.md) with a trusted public origin and a
fleet-shared Redis replay store. The default `Accept` mode keeps unbound Bearer tokens eligible; `Require`
mode requires sender binding on every request. Opted-in bound tokens must use the DPoP authorization
scheme and an ES256 proof. Other routes and `Authentication:JwtBearer` retain their existing rejection of
sender-constrained tokens. Proof and nonce challenges differ from the ordinary Bearer responses below;
see [the DPoP policy and operational requirements](dpop.md).

### Responses

| Situation | Response |
|-----------|----------|
| Path still percent-encoded after decoding, or containing a backslash, repeated `/` separators, a `;` (path parameter, as in `/mcp/..;/api`) or a `.`/`..` segment, on any route when bearer routes are configured | `400` before route selection, no challenge |
| No bearer token (a browser session does not count) | `401`, `WWW-Authenticate: Bearer resource_metadata="<ResourceMetadataUrl>"` |
| Token invalid, expired, wrongly signed, from another issuer or for another audience; without a single `sub`; or without a claim a `ClaimMappings` entry reads | `401`, `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="…"` |
| Token lacks a required scope | `403`, `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required scopes>", resource_metadata="…"` |
| Token does not satisfy the claim requirements that apply on the route | `403` |
| Token carries no single usable tenant, or the tenant fails verification | `403` |
| Bearer route resolves a rehearsal, but the target service does not use forwarded identity `v1` | `403`, without forwarding the request |
| The issuer's metadata or keys have never been retrieved, or the metadata names another issuer | `503` with `Retry-After: 30` |
| Bearer-route token on any other path — whatever the case of the scheme or the whitespace after it, and in any of several `Authorization` headers | `401`, `WWW-Authenticate: Bearer error="invalid_token"` |

`resource_metadata` is omitted when the route declares no `ResourceMetadataUrl`. Every refusal in the table
carries `Cache-Control: no-store` and a small JSON body with `Content-Type: application/json`, never a page or a
redirect; the reason is logged, not returned. A `HEAD` request gets the same status and headers without a body.

| Status | Body |
|--------|------|
| `400` | `{"error":"invalid_request"}` |
| `401` | `{"error":"unauthorized"}` |
| `403` for a missing scope | `{"error":"insufficient_scope"}` |
| `403` when the service does not support forwarding a rehearsal | `{"error":"rehearsal_unsupported"}` |
| `403` otherwise | `{"error":"forbidden"}` |
| `404` (resource metadata on a route that has none) | `{"error":"not_found"}` |
| `405` | `{"error":"method_not_allowed"}` |
| `503` | `{"error":"service_unavailable"}` |

A route that accepts personal access tokens only advertises no OAuth metadata: its `401` challenge is
`WWW-Authenticate: Bearer realm="<resource key>"`, and a request for resource metadata is answered `404`.

The path of `ResourceMetadataUrl` (for example `/.well-known/oauth-protected-resource/mcp`) is forwarded to the
service backend for `GET` and `HEAD` without authentication and without any identity headers, `Cookie` or
`Authorization`, so a client can discover the authorization server before it has a token. The backend serves the
document. Any other method on that path is answered `405` with `Allow: GET, HEAD` and `Cache-Control: no-store`.

### Forwarded headers

A request accepted on a bearer route is forwarded to the service backend with the following headers. A token naming a rehearsal that cannot be honored is refused with `403` before anything is forwarded; see [Rehearsals](rehearsals.md#machine-and-delegated-clients).

| Header | Value |
|--------|-------|
| `x-ms-client-principal` | The principal: `identityProvider` from the route's `IdentityProvider`, `userId` from `sub`, `userDetails` from `preferred_username`, else `name`, else `sub`, roles `anonymous` and `authenticated` plus any the service's [role authorities](services.md#role-authorities) grant, and the token's claims — after the route's `ClaimMappings` have applied. |
| `x-ms-client-principal-id`, `x-ms-client-principal-name` | As for a browser session, from the same principal. |
| `Tenant-ID` | The tenant from the token. |
| `x-cratis-token-scope` | The granted scopes, space-separated. |
| `x-cratis-token-client-id` | The client the token was issued to, from `azp` or else `client_id`. This is the client's *asserted* identity: a public client cannot prove which program is using it. |
| `x-cratis-rehearsal` | The rehearsal the token or its client registration names, when [rehearsal selection](rehearsals.md#machine-and-delegated-clients) is open and the service is signed with the HMAC proof. Absent means production. |
| `X-Forwarded-Proto` | The effective request scheme after trusted forwarded-header processing. Replaces every client-supplied value; normally `https`, or `http` only under an explicit transport exemption. |

The principal also carries claims AuthProxy writes itself: `urn:cratis:bearer:issuer`, `urn:cratis:bearer:subject`
(the token's own `sub`, kept when a mapping rewrites `sub`), `urn:cratis:bearer:client-id` and one
`urn:cratis:bearer:scope` per scope. On a route that requires an OAuth grant it also writes `urn:cratis:bearer:credential-id`,
the credential identifier of the grant as the issuer's introspection endpoint reports it. Every device paired through one client
shares the client id; the credential id is what tells two devices apart, and a backend that records or revokes
per-device use keys on it. It comes only from the issuer's answer, never from the token, and is covered by the signed principal. Exactly one `urn:cratis:bearer:resource` claim records the configured
resource audience that exactly matched the validated token's `aud`, before claim mappings. If several
configured audiences match, AuthProxy chooses the ordinal-first match, independent of configuration or
token order. Trailing slashes remain significant. With forwarded-identity signing enabled this claim is
covered by the signed principal; it is distinct from the signing envelope's backend audience.
A token cannot supply any `urn:cratis:bearer:` or `urn:cratis:identity:`
claim, and role claims in the token are not forwarded: a token never grants a role. When the route's service
has [role authorities](services.md#role-authorities), AuthProxy asks them about the token's subject and adds the
roles they grant; the token itself still grants none.

Every inbound copy of these headers is removed on every route, bearer or not. The `Cookie` header is not
forwarded on a bearer route, and neither is `Authorization` unless the route sets `ForwardAuthorizationHeader`.
Except for `X-Forwarded-Proto`, every other request header is passed through as for any proxied request;
AuthProxy adds no `Service-ID`.

### One token for every organization

By default the tenant a bearer route forwards is the token's own tenant claim, so a token works in one organization. Set
`Organizations` on the route to let one token work in every organization a person belongs to, with AuthProxy deciding
which one a request is for, before the service sees it:

```json
{
  "PathPrefix": "/mcp",
  "Organizations": { "Endpoint": "/api/internal/organizations", "Header": "X-Organization", "CacheSeconds": 30 }
}
```

For each request on the route AuthProxy:

1. asks the service backend's `Endpoint` which organizations the token's person belongs to. The request carries the same
   identity headers (and signature, when forwarded-identity signing is configured) as a forwarded request. The service answers
   `{"default": "id", "organizations": [{"id": "...", "name": "..."}]}`, and `403`/`401` for a person it does not know;
2. takes the organization the request names in `Header` (default `X-Organization`), else the person's `default`, else their only
   organization;
3. refuses with `403` (`not_a_member`) an organization the person is not a member of, `403` (`organization_required`) when several
   remain and none is named, `403` (`no_organization`) for a person with none and `400` for two names, all with
   `Cache-Control: no-store` and without forwarding;
4. refuses with `503` (`organizations_unavailable`) when the service cannot answer. It never falls back to the token's own tenant;
5. forwards the chosen organization as `Tenant-ID`.

The token itself names only the product, so one sign-in serves every organization. The answer is cached per person for
`CacheSeconds` (default 30, at most 300; 0 asks every time), so a removed membership takes effect within that time.
The service should not take an organization from anywhere else: the header is AuthProxy's input, not the service's.

### HTTPS is required

Requests matching a bearer route prefix require HTTPS before AuthProxy reads or evaluates a credential.
Plain HTTP receives `400` with `invalid_request`, no authentication challenge, and is never forwarded.
The effective scheme is read after trusted forwarded-header processing: when TLS terminates at ingress,
[trust that ingress proxy](trusted-proxies.md) or bearer traffic arriving over HTTP is refused.
Startup warns when bearer routes are configured outside `LocalDevelopment` and ingress trusts no proxies.

`Profile: LocalDevelopment` permits HTTP. A loopback request also permits HTTP only when **both** its
effective remote IP address and its host are loopback (the host uses URI loopback semantics). A loopback
Host header alone, or a loopback ingress serving a public host, cannot bypass HTTPS. The public
protected-resource metadata endpoint is unchanged: it carries no authenticated identity and remains
available over HTTP; this exception does not apply to requests matching the bearer route prefix.

### Identity verification is not applied

A bearer route **never calls `/.cratis/me`**, whatever `IdentityVerification` says. That endpoint answers for
browser sessions, and a product cannot be assumed to answer it correctly for a principal authenticated by a token.
The consequences:

- Under explicitly configured `IdentityVerification: BestEffort`, a service answering `403` on `/.cratis/me` refuses a
  browser session — but not a token on a bearer route. A user whose browser session a service refuses there can
  still reach the service with a token. **The backend must enforce tenant membership** and what the user may do
  with the scopes the client was granted. AuthProxy logs a warning at startup for every bearer route in a
  deployment where some service answers `/.cratis/me`, unless the route sets `AcceptWithoutIdentityVerification`
  to state that this is intended.
- Under `IdentityVerification: Required` (the default), AuthProxy refuses to start with a bearer route unless the route sets
  `AcceptWithoutIdentityVerification`.
- No identity details are resolved, so no `.cratis-identity` cookie is written.

See [Bearer routes](services.md#bearer-routes).

### Revocation: edge introspection

Validating a token's signature and expiry cannot tell that the issuer has since revoked it: a stolen or
withdrawn token keeps working until it expires. When an issuer sets `Introspection`, AuthProxy asks the issuer's
RFC 7662 introspection endpoint whether the token is still active, after the token has passed local validation
and before the request is forwarded.

```json
{
  "AuthProxy": {
    "Services": {
      "app": {
        "BearerRoutes": [
          {
            "PathPrefix": "/mcp",
            "Issuers": [
              {
                "Issuer": "https://auth.example.test/",
                "Introspection": {
                  "Endpoint": "https://auth.example.test/connect/introspect",
                  "ClientId": "authproxy",
                  "CacheDuration": "00:00:30"
                }
              }
            ],
            "Audiences": ["direct-api"]
          }
        ]
      }
    }
  }
}
```

Set `ClientSecret` through the environment or a secret store, not in a committed file. The configuration is per
issuer, so every route that trusts that issuer asks the same endpoint with the same client credential. The
issuer must allow that client to introspect tokens for every audience its routes accept.

| Endpoint says | Route `Refuse` (default) | Route `Accept` |
|---------------|--------------------------|----------------|
| Token active | Forwarded | Forwarded |
| Token not active | `401` `invalid_token`, the same answer as any invalid token | `401` `invalid_token` |
| Cannot be asked: timeout, error status, throttled, redirect, unreadable answer, or AuthProxy's own client refused | `503` with `Retry-After` | Forwarded on local validation alone, with a warning; a token exchanged through `TokenExchange` is still refused with `503` and `Retry-After` |

- **A revoked token is refused within `CacheDuration`** (at most thirty seconds): an *active* answer is reused for
  that long, never longer than the token's own expiry. Set `CacheDuration` to zero to ask on every request.
- Only an active answer is cached, so a refusal or a failure is asked again on the next request.
- Introspection can narrow who gets through but never widen the JWT's permissions. An answer naming a different
  subject, issuer, client or token type than the validated token is treated as inactive. Ordinary bearer routes use
  only activity; v2 OAuth-grant envelopes also require the authoritative credential evidence described below.
- The endpoint receives the token and AuthProxy's client credential only, over an HTTP client that follows no
  redirects and sends no cookies. Only tokens that passed local validation are sent. Concurrent requests with the
  same token share one call.
- Neither the token nor its hash, the client secret or an answer body is written to a log.
- **An exchanged token is never forwarded while introspection is unavailable.** A request whose token came from
  `TokenExchange` gets `503` with `Retry-After` even with `IntrospectionUnavailable: Accept`. AuthProxy keeps the
  exchange, so it is reused once activity can be verified again, and never past its original expiry. Only an
  inactive or revoked answer discards it.
- `Accept` on an MCP route is refused at startup: an MCP route must not accept a token that could not be
  confirmed. AuthProxy logs a warning at startup for an MCP route whose issuer has no `Introspection`.
- This is a decision made once per request at the edge. Backends should keep validating what they are sent, and
  the generic [JWT Bearer](#jwt-bearer-api) scheme is not covered.
- Introspection adds a dependency on the issuer to each uncached request; size `Timeout` and `CacheDuration`
  for it.

A service using [v2 forwarded identity signing](forwarded-identity-signing.md#v2-infrastructure) requires
`ForwardAuthorizationHeader: true` and issuer introspection on its OAuth bearer routes. An active answer must
include `credential_kind: "oauth-grant"` and a lowercase canonical UUID `credential_id`. An optional JWT `cid`
must match that ID; it cannot supply a missing credential ID. An optional numeric, non-negative `cache_epoch`
becomes the signed policy epoch. Credential evidence shares the original active-answer cache deadline, at most
30 seconds and never past token or answer expiry. Failed and inactive answers remain uncached.

The verified JWT must also contain the Cratis Identity person issuer/subject, `idp`, original `auth_time` and
`acr: "basic"`. Missing credential evidence, a `cnf` member, or unavailable introspection refuses an envelope
request even with `IntrospectionUnavailable: Accept`. DPoP routes are not supported for these envelopes.
The raw bearer travels to the backend together with a signed SHA-256 token hash; configure the backend to
verify both rather than treating the hash as a replacement for Authorization. PAT bearer routes remain
unwrapped and do not use OAuth-grant evidence.

---

## Back-channel client credentials

AuthProxy can also issue bearer tokens itself after a proxied service verifies the supplied
client credentials over a private back channel. The tokens can share their route prefix with a bearer route
of the same service; see [Sharing a prefix with client credentials](services.md#sharing-a-prefix-with-client-credentials).

1. The client sends `POST /.cratis/token`
2. The request body uses standard OAuth form fields:
   - `grant_type=client_credentials`
   - `service=<service-key>` (optional when only one service has client credentials configured)
   - `client_id=<client-id>`
   - `client_secret=<client-secret>`
3. AuthProxy calls the configured downstream verification endpoint with a JSON payload:

```json
{
  "service": "portal",
  "routePrefix": "/api",
  "clientId": "orders-api",
  "clientSecret": "<client-secret>"
}
```

1. Any `2xx` response mints a bearer token scoped to that service and route prefix
2. Any `4xx` response rejects the credentials
3. Any `5xx` response is treated as a downstream verification failure

Successful responses from `/.cratis/token` look like this:

```json
{
  "access_token": "<authproxy-issued-token>",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "<authproxy-issued-refresh-token>"
}
```

The issued bearer token can then be used on the configured route prefix (for example `/api/**`).
AuthProxy validates that the token is used against the same configured service and route before
forwarding the request.

### Resolving a tenant from the verification response

The `2xx` response from the verification endpoint may optionally include a JSON body with a `tenant` property:

```json
{
  "tenant": "acme"
}
```

When present, AuthProxy embeds that value in the minted access token (and any refresh token issued
alongside it) as a `cratis/tenant` claim. The claim travels with the token for its entire lifetime, so
every subsequent request authenticated with that token carries it.

To have AuthProxy resolve the tenant and set the `x-cratis-tenant-id` header on proxied requests, add a `Claim`
[tenant resolution strategy](tenancy.md#claim-strategy-options) pointing at that claim type:

```json
{
  "Cratis": {
    "AuthProxy": {
      "TenantResolutions": [
        { "Strategy": "Claim", "Options": { "ClaimType": "cratis/tenant" } }
      ]
    }
  }
}
```

Like every other `Claim`-resolved value, the tenant returned by the verification endpoint is matched
against the `SourceIdentifiers` configured for each entry in `Cratis:AuthProxy:Tenants` — it is not
used directly as the Cratis tenant ID unless a tenant also lists it as one of its own source identifiers.
See [Tenant registry](tenancy.md#tenant-registry) for how that mapping works.

### Refreshing a token

A client can exchange a refresh token for a new access token without resupplying its client
credentials:

1. The client sends `POST /.cratis/token`
2. The request body uses:
   - `grant_type=refresh_token`
   - `refresh_token=<refresh-token>`
3. AuthProxy validates the refresh token and, if it is still valid, mints a new access token
   and a new refresh token for the same service, client, and tenant — the response shape is
   identical to the one shown above.

Refreshing is secretless: refresh tokens are not re-verified against the downstream service, since
the client secret is not resent, so AuthProxy trusts the refresh token itself rather than calling
back to the target service. Rotating the client secret at the service therefore does not end an
existing chain of refresh tokens. There is no revocation list: a leaked refresh token remains
usable until it expires, so treat it as a credential and keep its exposure to the same standard as
a client secret.

Every chain of refreshed tokens has one absolute deadline, counted from the original
`client_credentials` grant. It defaults to 30 days and is set per service with
`Cratis:AuthProxy:Services:<key>:ClientCredentials:RefreshTokenFamilyLifetime` (for example
`30.00:00:00`; it must be greater than zero). Refreshing returns a new refresh token with the
same deadline and never extends it, and access tokens never outlive it. Each refresh token also
expires after 30 days without being used. When the deadline passes, `/.cratis/token` answers
`401 Unauthorized` with `error: "invalid_grant"` and the client requests a new token with its
client credentials.

Refresh tokens issued by earlier versions keep working until their own original expiry, which
becomes the deadline of the chain they start.

During a rolling upgrade, a replica still on an earlier version rejects the refresh tokens issued by
an upgraded replica, and a downgrade has the same effect. Clients may then need to request a new
token with their client credentials while the rollout completes.

An expired or unrecognized refresh token is rejected with `401 Unauthorized` and
`error: "invalid_grant"`. Refresh tokens cannot be used as access tokens (and vice versa) — each is
protected separately, so presenting one where the other is expected is always rejected.

### Data Protection keys and horizontal scaling

The authentication cookie and AuthProxy-issued client-credentials access and refresh tokens are all
encrypted using ASP.NET Core Data Protection. By default, keys are not shared across instances. Running
more than one AuthProxy replica, or needing sessions and client-credentials tokens to survive a restart,
requires a shared key store. The simplest is a persistent, shared volume that
`Cratis:AuthProxy:DataProtectionKeysPath` points at; Azure Blob Storage and Redis are also supported, see
[Data Protection keys](data-protection.md):

```json
{
  "Cratis": {
    "AuthProxy": {
      "DataProtectionKeysPath": "/mnt/dataprotection-keys"
    }
  }
}
```

Without this, a client-credentials token minted by one replica will fail to validate on another,
and all outstanding tokens and sessions are invalidated on every restart.
