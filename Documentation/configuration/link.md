---
title: "Credential Linking"
description: "Let a signed-in user prove control of another identity-provider login and link it to their account through AuthProxy without replacing their session."
---

# Credential Linking

AuthProxy can let an **already signed-in** user prove control of an additional identity-provider login and
associate it with their existing account — without ever replacing their current session. This is the
proof-of-control building block behind an application's "add a credential" feature.

```text
GET /.cratis/link?token=<one-time-link-token>                                  → embeddable provider-selection page
GET /.cratis/link/{scheme}?returnUrl=<relative-url>&token=<one-time-link-token> → confirmation page for one provider
POST /.cratis/link/{scheme}  (form: token, returnUrl, antiforgery field)         → challenge for one provider
GET /.cratis/link/complete                                                     → completion page
```

It is deliberately **not** the same as `/.cratis/login/{scheme}`: login signs the authenticated identity into
the primary session cookie (which, for a second identity, would swap who the user is — effectively logging
them out of the original account). The link flow authenticates the second provider, captures its subject,
and hands that subject to the application, all while leaving the primary session untouched.

---

## Embedding the flow in the application

The flow is designed to run inside a **modal iframe** on the application's own page. There is one hard
constraint it is built around: the provider leg cannot be framed. External identity providers
(`login.microsoftonline.com`, `accounts.google.com`, …) send `X-Frame-Options: DENY` /
`frame-ancestors 'none'` on their sign-in pages, so any challenge honored inside an iframe leaves a dead
frame. The flow is therefore split:

- **The iframe shows AuthProxy pages only.** The application embeds `/.cratis/link?token=…` — the
  provider-selection page. It lists the configured providers and, on a click, opens
  `/.cratis/link/{scheme}` with `window.open` — a separate **top-level** window where the provider
  authenticates. AuthProxy enforces this shape server-side: a navigation to `/.cratis/link/{scheme}` whose
  `Sec-Fetch-Dest` says it is framed is answered with the selection page instead of a challenge.
- **The provider window reports back over a `BroadcastChannel`.** The completion page
  (`/.cratis/link/complete`, where the flow ends by default) and the failure page broadcast
  `{ type: 'cratis:credential-link-complete' }` / `{ type: 'cratis:credential-link-failed' }` on the
  same-origin channel `cratis.credential-link` — deliberately not `window.opener`, which an identity
  provider's `Cross-Origin-Opener-Policy` can sever mid-flow. The completion window then closes itself.
- **The framed page signals the parent with `postMessage`.** On either outcome the selection page forwards
  the message to `window.parent`, targeted at the configured embed ancestor origins (never `*`), so the
  application can close its modal and refresh — or leave the modal open for a retry after a failure.

Embedding is **off by default**. The link pages send `Content-Security-Policy: frame-ancestors 'none'`
(plus `X-Frame-Options: DENY`) until the deployment names the origins allowed to frame them:

```dotenv
Cratis__AuthProxy__Link__EmbedAncestors__0=self
```

`self` means the proxy's own origin — the common case, where the application is served through the proxy.
Additional entries may name other origins (e.g. `https://app.example.com`). This setting opens the **link
pages only**; sign-in and selection pages always refuse framing, and proxied application responses are
never touched.

Opening `/.cratis/link/{scheme}` directly in a popup or top-level redirect — the pre-embedding shape —
shows the confirmation page described below, whose button starts the provider challenge.

---

## How it works

1. **The application mints a one-time link token.** When the user starts "add a credential", the application
   first verifies the request is not on behalf of another user, then issues a short-lived, single-use
   token bound to the signed-in account. The application opens the popup at
   `/.cratis/link/{scheme}?returnUrl=…&token=…`. The `scheme` is a configured provider scheme (the same value
   used by `/.cratis/login/{scheme}`, e.g. `github`). The application must refuse to mint a link token during an
   on-behalf session. AuthProxy does not issue these tokens and cannot inspect an application's opaque token to
   determine who owns it.
2. **The user confirms, then AuthProxy challenges the provider.** A `GET` to `/.cratis/link/{scheme}` never
   reaches the provider: it answers with a confirmation page (`link-confirm.html`, never framed) whose form
   posts the token and return URL back to the same path together with an antiforgery token. Only that `POST` —
   which must carry a valid antiforgery cookie and form token, and read its values from the form, never the
   query string — starts the challenge. The request must come from an authenticated session (an anonymous
   request is rejected with `401`; an unknown scheme with `404`; a missing token or an invalid antiforgery
   token with `400`; any method other than `GET` or `POST` with `405`). The challenge carries a link-mode marker,
   the link token, the selected provider, and both the confirming account and its session binding in the
   protected authentication properties. If the confirmation arrives with an on-behalf session, AuthProxy
   ends that session but refuses to start a provider challenge. Retry as the signed-in account, with a
   token issued to that account.
   If the end cannot be confirmed or the application has not acknowledged it, AuthProxy answers `502` without
   starting the provider challenge and keeps the on-behalf cookie so a retry can confirm the end.
3. **On the provider callback the identity is captured, not signed in.** First the callback is checked: the
   provider must be the one selected, and the flow must carry the account binding. When the callback arrives
   with the session cookie, that session must be the account that confirmed the link; any mismatch ends on the
   generic failure page without contacting the application. Providers that answer with a cross-site form post
   (the `FormPost` response mode) do not get the session cookie sent with the callback. Only for a `POST`
   callback from a provider configured for `FormPost` may the cookie be absent. AuthProxy then relies on
   the protected flow state, created only by a confirmation with a valid antiforgery token. Whenever the
   session cookie is present, a mismatch is always refused. Then, instead of writing the primary
   authentication cookie, AuthProxy `POST`s the freshly authenticated identity and the confirming account
   to the configured [`ExchangeUrl`](#configuration), with the link token as the bearer credential. The
   user's original session is preserved.
4. **AuthProxy ends the flow — completion only when the exchange succeeded.** On success the browser is
   redirected to the supplied `returnUrl`, or to the flow's own completion page (`/.cratis/link/complete`)
   when none was supplied — which broadcasts the outcome and closes the window. If the exchange did not
   succeed — the endpoint is not configured, the link token or the provider subject could not be resolved,
   the endpoint was unreachable, or the application answered with a non-2xx status — the browser receives a
   generic link-failure page with HTTP `403` instead, and never the completion redirect. The page is the
   same for every cause, so it reveals nothing about which one occurred; the cause is logged for the
   operator. A failed provider round-trip (correlation failure, provider error, the person cancelling)
   ends on the same failure page — never on the sign-in selection page, whose full sign-ins would offer to
   replace the very session the link was preserving. In every case the user's primary session is left
   exactly as it was.

## Link-token ownership

The application mints the link token and decides whether it may be exchanged. At issuance, refuse requests
in an [on-behalf session](on-behalf-sessions.md#what-the-application-receives-on-every-request): on those
requests, `x-ms-client-principal` carries the **represented user**, not the signed-in actor. Use the trusted
`x-cratis-on-behalf-actor` and `x-cratis-on-behalf-assertion` headers to recognize on-behalf requests
and refuse issuance. Do not mint a token for either identity in that session.

For a normal signed-in request, resolve the account from the trusted `x-ms-client-principal` and record it
as the token's owner. At exchange, require a supported payload version and a well-formed `confirmingAccount`.
Resolve it to an application account using the same identity mapping used at issuance. Refuse the exchange
(for example, with `403`) if the account cannot be resolved unambiguously or does not own a valid, unexpired,
unused token. Consume the token once as part of recording the link, and return `2xx` only after the link is
recorded. Do not use the top-level `subject` or `email` to check who owns the token: they describe the new
login, not the confirming account.

### Exchange payload

AuthProxy sends `Authorization: Bearer <one-time-link-token>`. A version `2` body can look like this when
both accounts use [canonical federated identity](authentication.md#canonical-federated-identity):

```json
{
  "subject": "new-provider-subject",
  "providerKey": "other-provider",
  "issuer": "https://other-provider.example.com",
  "identityProvider": "other-provider",
  "version": 2,
  "confirmingAccount": {
    "userId": "signed-in-subject",
    "identityProvider": "original-provider",
    "providerKey": "original-provider",
    "issuer": "https://original-provider.example.com",
    "signInProvider": "original-provider-scheme"
  }
}
```

The fields in `confirmingAccount` describe the browser session at confirmation, not the provider callback.
`userId` and `identityProvider` match the corresponding fields of the forwarded client principal. For a
canonical session, compare `(providerKey, issuer, userId)` with the forwarded `urn:cratis:identity:provider-key`,
`urn:cratis:identity:issuer`, and `urn:cratis:identity:subject` claims. `signInProvider`, when recorded,
matches the `urn:cratis:session:sign-in-provider` claim exposed by
[optional browser-session context](forwarded-identity-signing.md#optional-browser-session-context).
A legacy session has no `providerKey`; its `issuer` matches the forwarded `iss` claim when present. Only
accept a legacy session if the forwarded identity fields uniquely identify the application's account.
Never use `userId` alone across providers or issuer boundaries.

The existing top-level fields still describe the selected provider's freshly authenticated login. Legacy
providers send `subject` and `identityProvider`; canonical providers also send `providerKey` and `issuer`.
Use the complete `(providerKey, issuer, subject)` tuple to identify a canonical login. `email` and
`emailVerified` are included when known, as for invitation completion (`email`, then an address-shaped
`preferred_username`; `email_verified`). They are not account identifiers.

`version` and `confirmingAccount` are additive, so older applications that ignore unknown fields can
continue exchanging tokens. AuthProxy always sends both. A link confirmation started before the
confirming account was recorded is refused at the provider callback without calling the exchange
endpoint, and the user restarts the link. Requests from older AuthProxy versions can still arrive
without either field; once you enforce ownership, refuse those exchanges rather than falling back to
trusting the token alone.

---

## The `returnUrl` parameter

`returnUrl` is echoed back to the browser after the link completes, so it is constrained to a **same-site
relative path** (a single leading `/`, but not `//`). Anything else — including an absolute URL to another
origin — falls back to the flow's own completion page (`/.cratis/link/complete`), so the endpoint can never
be turned into an open redirect. Omitting `returnUrl` lands on the completion page too, which is the right
default for the embedded flow.

---

## Configuration

Set the application endpoint that records the freshly authenticated subject under
`Cratis:AuthProxy:Link:ExchangeUrl`. It is the link counterpart of `Cratis:AuthProxy:Invite:ExchangeUrl`.

```json
{
  "Cratis": {
    "AuthProxy": {
      "Link": {
        "ExchangeUrl": "https://studio.example.com/api/internal/identity-providers/link",
        "EmbedAncestors": ["self"]
      }
    }
  }
}
```

Equivalent environment variables:

```dotenv
Cratis__AuthProxy__Link__ExchangeUrl=https://studio.example.com/api/internal/identity-providers/link
Cratis__AuthProxy__Link__EmbedAncestors__0=self
```

`EmbedAncestors` names the origins allowed to embed the link pages in an iframe (see
[Embedding the flow in the application](#embedding-the-flow-in-the-application)); when empty — the default —
the link pages refuse framing entirely.

When `ExchangeUrl` is empty or the `Link` section is absent, there is nowhere to post the subject, so the link
callback cannot complete: the browser receives the generic link-failure page (HTTP `403`) rather than the
completion redirect. The flow is effectively disabled, and it fails visibly rather than reporting success for
a link that was never recorded.

> **Security.** The JSON body is not signed, and the one-time bearer token cannot prove that AuthProxy
> sent it. Before trusting `confirmingAccount` or the new login, ensure that only AuthProxy can call
> `ExchangeUrl`: keep it off public routes (including public routes through AuthProxy) or authenticate
> AuthProxy separately at the endpoint. Keep the token short-lived and single-use, and apply the
> application's own linking policy even when provider authentication succeeds.
