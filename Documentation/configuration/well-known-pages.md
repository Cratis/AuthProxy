---
title: "Well-Known Pages"
description: "Override the built-in AuthProxy HTML pages for provider selection, invitation and tenant errors, and HTTP errors by mounting your own pages."
---

# Well-Known Pages

AuthProxy serves built-in HTML pages for a range of conditions — provider selection,
invitation errors, tenant errors, and generic HTTP errors.
Every page can be **overridden** by mounting a directory of custom pages into the container.

---

## Built-in pages

The following pages are included with AuthProxy and are served automatically when the corresponding
condition is detected:

| File name | Condition | HTTP status |
|-----------|-----------|-------------|
| `404.html` | Included, but not currently served: a request for a missing resource receives a bare `404` without an HTML page. | 404 |
| `403.html` | The identity resolver denied access. | 403 |
| `not-authorized.html` | The caller is signed in but does not satisfy the claim requirements declared in [`Cratis:AuthProxy:Authorization`](authorization.md). | 403 |
| `tenant-not-found.html` | The resolved tenant does not exist in the platform (see [Tenant verification](tenancy.md#tenant-verification)). | 404 |
| `no-organization.html` | The caller is signed in and tenant resolutions are configured, but no tenant could be resolved and no lobby redirect applies (see [Tenancy](tenancy.md) and [Tenant selection](tenant-selection.md)). Tokens: `{{useAnotherAccountUrl}}`, `{{useAnotherAccountHidden}}`. | 403 |
| `account-mismatch.html` | A [sign-in hand-off](account-hand-off.md) named the account it expected and the identity provider returned a different one, so no session was established. Tokens: `{{signedInAccount}}`, `{{signedInAccountHidden}}`, `{{expectedAccount}}`, `{{expectedAccountHidden}}`, `{{useAnotherAccountUrl}}`, `{{useAnotherAccountHidden}}`. | 403 |
| `select-provider.html` | A protected resource was requested and multiple identity providers are configured, or a sign-in failed (see [Failed Sign-ins](failed-sign-ins.md)). The page reads the `.cratis-providers` cookie to render a sign-in button for each available provider, and shows a message when a `reason` query parameter is present. | 200 |
| `select-tenant.html` | Tenant selection is enabled and the authenticated user has not selected a tenant yet. The page reads the `.cratis-tenants` cookie to render selectable tenants. | 200 |
| `service-unavailable.html` | The tenant selection endpoint (`TenantsEndpoint`) could not be reached or did not return a usable answer, so the caller's tenants could not be determined. | 503 |
| `invitation-expired.html` | The JWT token on an invite link has passed its expiry time. Served in either phase — when the link is followed (Phase 1) and when the token is re-validated at the exchange (Phase 2). | 401 |
| `invitation-invalid.html` | The JWT token on an invite link is malformed or has an invalid signature. Served in either phase — when the link is followed (Phase 1) and when the token is re-validated at the exchange (Phase 2). With `Invite.Attestation` configured, it is also served with `403` when the signed invitation exchange fails. | 401 or 403 |
| `invitation-required.html` | An unauthenticated caller reaches a lobby-mode proxy (`Invite.RedirectToLobbyWhenTenantUnresolved` is `true` and `Invite.Lobby.Frontend.BaseUrl` is set) without a valid invitation token or pending invite cookie. | 401 |
| `invitation-select-provider.html` | A valid invite link was followed and multiple identity providers are configured. The page reads the `.cratis-providers` cookie to render a sign-in button for each available provider. | 200 |
| `invitation-subject-already-exists.html` | The authenticated user's subject is already associated with an existing account during invite exchange (Phase 2). | 409 |
| `invitation-email-unavailable.html` | Gateway email binding is enabled (`Invite.RequireVerifiedEmail` with `Invite.EmailClaim`), but the identity provider supplied no authenticated-session email address (Phase 2). | 403 |
| `invitation-email-mismatch.html` | Gateway email binding is enabled (`Invite.RequireVerifiedEmail` with `Invite.EmailClaim`), and the identity provider supplied another address or did not report the address as verified (Phase 2). With `Invite.Attestation` configured, a missing, duplicated, malformed or non-`true` `email_verified` claim counts as not verified. | 403 |
| `code-email.html` | The address page of a [code sign-in](code-sign-in.md), at `/signin-{scheme}`. Tokens: `__CRATIS_CODE_ACTION__`, `__CRATIS_CODE_STATE__`, `__CRATIS_CODE_PROVIDER__`, `__CRATIS_CODE_ADDRESS__`, `__CRATIS_CODE_ADDRESS_LOCKED__` (`readonly` for an invitation bound to an address), `__CRATIS_CODE_ERROR__` (`invalid-email` or `start-over`). The form posts `state`, `step=request` and `email`. | 200 |
| `code-verify.html` | The code page of a [code sign-in](code-sign-in.md). Tokens: `__CRATIS_CODE_ACTION__`, `__CRATIS_CODE_STATE__`, `__CRATIS_CODE_PROVIDER__`, `__CRATIS_CODE_ADDRESS__`, `__CRATIS_CODE_CHALLENGE__`, `__CRATIS_CODE_LENGTH__`, `__CRATIS_CODE_ERROR__` (`wrong`). The form posts `state`, `step=verify`, `challenge`, `address` and `code`. | 200 |
| `link-select-provider.html` | The embeddable provider-selection page of the [credential-link flow](link.md), served at `/.cratis/link`. Lists providers, opens the chosen provider's link challenge in a top-level window, and reports the outcome to its embedding parent. | 200 |
| `link-confirm.html` | The confirmation page a `GET` to `/.cratis/link/{scheme}` is answered with. Its form posts back to the same path with an antiforgery token, and only that post starts the provider challenge. It is never framed. Tokens: `__CRATIS_LINK_ACTION__`, `__CRATIS_LINK_PROVIDER__`, `__CRATIS_LINK_TOKEN__`, `__CRATIS_LINK_RETURN_URL__`, `__CRATIS_LINK_ANTIFORGERY_FIELD__`, `__CRATIS_LINK_ANTIFORGERY_TOKEN__`. | 200 |
| `link-complete.html` | A credential link completed, at `/.cratis/link/complete`. Broadcasts the completion on the link flow's `BroadcastChannel` and closes its window. | 200 |
| `link-failed.html` | A credential link did not complete — the provider round-trip failed or the exchange was refused (see [Credential Linking](link.md)). Broadcasts the failure so an embedding selection page can offer a retry. | 403 |

---

## Signing out from a page

A signed-in person who lands on a dead-end page — `403.html`, `not-authorized.html`, `no-organization.html`,
`tenant-not-found.html`, `service-unavailable.html`, `select-tenant.html` or one of the signed-in invitation
errors — has nowhere to go: everything reachable is behind the gate that just refused them, so they are stuck
with whichever account the browser holds a session for. Every one of those built-in pages therefore carries a
**Sign out** link to the [logout endpoint](logout.md):

```html
<a class="button" href="/.cratis/logout?redirect=/">Sign out</a>
```

When you override a page, keep that link on any page a signed-in person can reach and that offers no other way
forward. Guidance:

- Link to `/.cratis/logout` on the same host the page is served from. It is a plain `GET`, anonymous, and needs
  no JavaScript or token, so it works from a static page.
- Use a **relative** `redirect` (`/`) to come back to the site. After logout the next visit lands on the sign-in
  page, so the person can choose another account. To land somewhere else, use an absolute `redirect` whose origin is
  allow-listed (see [the `redirect` parameter](logout.md#the-redirect-parameter)).
- Do not show the link on pages for people who are not signed in (`invitation-expired.html`,
  `invitation-invalid.html`, `invitation-required.html`, provider selection) — there is no session to end.
- Applications that render their own error screens (for example a "no license" notice) should link to the same
  endpoint rather than implement sign-out themselves, so the identity provider session ends too.

---

## Overriding pages

Mount a directory into the container and point `Cratis:AuthProxy:PagesPath` at the mount path.
AuthProxy looks up each page by its conventional file name inside that directory.
Any page file that is present overrides the built-in default; missing files fall back to the built-in version.

```json
{
  "Cratis": {
    "AuthProxy": {
      "PagesPath": "/mnt/pages"
    }
  }
}
```

Equivalent environment variable:

```dotenv
Cratis__AuthProxy__PagesPath=/mnt/pages
```

### Container mount example (Docker Compose)

```yaml
services:
  authproxy:
    image: cratis/authproxy:latest
    volumes:
      - ./my-pages:/mnt/pages
    environment:
      Cratis__AuthProxy__PagesPath: /mnt/pages
```

### Translated pages

Add a file named `<page>.<language-tag>.html` to your pages directory. For example, add
`not-authorized.nb.html` for Norwegian Bokmål. Keep the untagged `not-authorized.html` as your default, or
leave it out to use the built-in default. Translated pages use the same assets and substitution tokens as
untagged pages.

AuthProxy discovers translations at startup, so restart it after adding or renaming files. It matches the
browser's `Accept-Language` against the available tags, respecting quality weights, parent tags (for
example, `nb-NO` can match `nb`), and the `no` alias for `nb`. If no translation matches, AuthProxy serves
the default page. For a selected translation it sets the HTML `lang` attribute and `Content-Language`.
Pages with translations also send `Vary: Accept-Language` so caches keep the language variants separate.

### Page assets

Pages can reference stylesheets, images, and other assets.  
Place asset files in the same pages directory — they are served at the `/_pages/` URL prefix.

```html
<!-- inside your custom page -->
<link rel="stylesheet" href="/_pages/styles.css" />
<img src="/_pages/logo.svg" alt="Logo" />
```

---

## Provider selection pages

`select-provider.html` and `invitation-select-provider.html` both serve the same purpose —
letting the user choose an identity provider when multiple are configured — but they are
triggered by different flows:

| Page | Triggered by |
|------|-------------|
| `select-provider.html` | Direct navigation to a protected resource when not yet authenticated. |
| `invitation-select-provider.html` | Following a valid invite link. |

Both pages receive provider data via the `.cratis-providers` cookie and work identically
from a customization standpoint.  See [Provider Selection Pages](invitation-provider-selection.md)
for the full cookie schema, JavaScript examples, and guidance on building a custom branded page.

---

## Invitation error pages

Invitation error pages use **full descriptive names** rather than numeric HTTP status codes because
they represent application-level conditions, not generic HTTP errors.

### `invitation-expired.html`

Served when an invite token has a valid signature but has passed its `exp` claim. AuthProxy validates
the token both when the `/invite/<token>` link is followed (Phase 1) and again at the post-login
exchange (Phase 2), so this page is served whenever an expired token is detected in either phase.
The user should request a fresh invitation.

### `invitation-invalid.html`

Served when an invite token is malformed, carries an invalid signature, or cannot be parsed at all.
Because AuthProxy re-validates the token at the Phase-2 exchange — not only when the link is first
followed — this page is also served if a tampered or forged token is presented at the exchange.

### `invitation-subject-already-exists.html`

Served during Phase 2 (post-login invite exchange) when the exchange endpoint returns HTTP 409 Conflict,
indicating that the authenticated user's subject is already associated with an existing account.

### `invitation-email-mismatch.html`

Served during Phase 2 (post-login invite exchange) when gateway email binding is enabled — the
`Invite.EmailClaim` claim is configured — the invite token was issued for a specific email address — and
the provider supplied another address or did not report the address as verified. This is distinct from
a provider that supplied no address at all.

What counts as unverified depends on the mode. In the legacy unsigned exchange (no `Invite.Attestation`) only
an explicit `email_verified=false` mismatches, and an absent claim is forwarded as `null` for the backend to
judge. With `Invite.Attestation` configured, completion fails closed: only a single `email_verified` claim
parsing to exactly `true` counts as verified, so a missing, duplicated, malformed or non-`true` claim is
answered with this page as well.

### `invitation-email-unavailable.html`

Served during Phase 2 when gateway email binding is enabled and the identity provider supplied no
authenticated-session email address. The invite may still target the correct person, but AuthProxy has no
address evidence to compare. Use this page to ask the invitee to choose an account or provider that exposes an
address, rather than telling them their address mismatched.

Email binding is off by default. See [Invitation to Organization](lobby/invitation-to-organization.md) for
configuration and the limits of provider-supplied `email_verified` evidence.

Replacement invitation selection, mismatch, and unavailable pages can display the HTML-encoded
`{{invitedEmail}}` token. Mismatch pages can also display `{{assertedEmail}}` when the provider supplied a
single usable address; otherwise it is empty, never inferred from a username. These display-only values
are restricted to a validated invitation and its correlated callback. Static page URLs and unrelated
failures receive no email evidence. See [Invitation email substitutions](error-pages.md#invitation-email-substitutions)
for the complete contract and an example.

---

## Tenant not found

`tenant-not-found.html` is served when tenant verification is enabled and the platform reports
that the resolved tenant ID does not exist. See [Tenant verification](tenancy.md#tenant-verification)
for how to configure the verification endpoint.

---

## No organization

`no-organization.html` is served with a `403` when a user is signed in but belongs to no organization:
tenant resolutions are configured, none resolved a tenant, and no lobby redirect applies. It is a `403`
rather than a `401` so a frontend does not mistake it for "not signed in" and loop back to the login flow.
See [Tenancy](tenancy.md) and [Tenant selection](tenant-selection.md).

Override it by placing a `no-organization.html` in the `Cratis:AuthProxy:PagesPath` directory. The page is
served to any caller, so a script that fetches a protected path such as `/.cratis/me` receives this HTML with
a `403`; check the response status before parsing it.

One common reason to land here is signing in as the wrong account at a provider the browser holds several
accounts at, so the page also offers **Use another account**:

```html
<a class="button primary" href="{{useAnotherAccountUrl}}" {{useAnotherAccountHidden}}>Use another account</a>
```

`{{useAnotherAccountUrl}}` is a login URL for the provider the session itself records, with
`select_account=1` so the provider shows its chooser. When the session records no usable provider both
tokens resolve so that the action is hidden: `{{useAnotherAccountUrl}}` is empty and
`{{useAnotherAccountHidden}}` becomes the `hidden` attribute. A replaced page that does not contain the
tokens renders exactly as it did before — substitution is a literal replace.

---

## Different account

`account-mismatch.html` is served with a `403` when a [sign-in hand-off](account-hand-off.md) named the
account it expected and the identity provider returned a different one. No session is established, so the
wrong account never reaches tenant resolution and never lands on the no-organization page.

| Token | Value |
|-------|-------|
| `{{signedInAccount}}` | The single address the provider asserted for the account that did sign in, HTML-encoded, or empty |
| `{{signedInAccountHidden}}` | `hidden` when there is no address to show, otherwise empty |
| `{{expectedAccount}}` | The address the hand-off's verified envelope disclosed, HTML-encoded, or empty |
| `{{expectedAccountHidden}}` | `hidden` when the envelope disclosed none, otherwise empty |
| `{{useAnotherAccountUrl}}` | A login URL for the same provider with `select_account=1` and, when disclosed, the expected account as `login_hint` |
| `{{useAnotherAccountHidden}}` | `hidden` when no action can be offered, otherwise empty |

Every displayed address goes through the same bounded encoder as the
[invitation email substitutions](error-pages.md#invitation-email-substitutions): a value outside those bounds
is shown as nothing rather than as something the page cannot vouch for, and braces are escaped so a value
cannot introduce another token. The page is static and needs no script.

A deployment that overrides `Cratis:AuthProxy:PagesPath` without placing an `account-mismatch.html` there
falls back to the built-in page shipped with AuthProxy; if neither exists the minimal inline fallback is
written instead, and the person is left with no recovery action — so override it or leave the built-in one
in place.

---

## Not authorized

`not-authorized.html` is served when [first-gate authorization](authorization.md) is configured and an
authenticated caller does not satisfy a required claim — a GitHub organization they do not belong to, a
role they do not hold. It is distinct from `403.html`, which answers the *application* refusing a caller it
does recognize; this one is the proxy refusing before the application is reached at all.

If you override it, **keep a way to sign out**. It is the only refusal whose remedy is to come back as
somebody else, and someone who signed in with the wrong account is otherwise stuck looking at a page that
will not change. The built-in page links to `/.cratis/logout?redirect=/`:

```html
<a href="/.cratis/logout?redirect=/">Sign out</a>
```

This is a good page to brand and to make specific — "ask #it-support for access to the planner" is far more
useful to the person reading it than "not authorized".
