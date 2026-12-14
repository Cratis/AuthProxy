---
title: "Custom Error Pages"
description: "Replace AuthProxy's built-in HTML error pages with your own by mounting a directory of custom pages and setting the PagesPath option."
---

# Custom Error Pages

AuthProxy serves user-friendly HTML pages for error conditions instead of bare HTTP status codes.
Every error page can be **overridden** by mounting a directory of custom pages into the container.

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
| `no-organization.html` | The caller is signed in and tenant resolutions are configured, but no tenant could be resolved and no lobby redirect applies (see [Tenancy](tenancy.md) and [Tenant selection](tenant-selection.md)). | 403 |
| `account-mismatch.html` | A [sign-in hand-off](account-hand-off.md) named the account it expected and the identity provider returned a different one. No session is established. | 403 |
| `select-tenant.html` | Tenant selection is enabled and the authenticated user has not selected a tenant yet. The page reads the `.cratis-tenants` cookie to render selectable tenants. | 200 |
| `service-unavailable.html` | The tenant selection endpoint (`TenantsEndpoint`) could not be reached or did not return a usable answer, so the caller's tenants could not be determined. | 503 |
| `invitation-expired.html` | An invite link was followed but the JWT token has passed its expiry time. | 401 |
| `invitation-invalid.html` | An invite link was followed but the JWT token is malformed or has an invalid signature (`401`), or, with `Invite.Attestation` configured, the signed invitation exchange failed (`403`). | 401 or 403 |
| `invitation-required.html` | An unauthenticated caller reaches a lobby-mode proxy (`Invite.RedirectToLobbyWhenTenantUnresolved` is `true` and `Invite.Lobby.Frontend.BaseUrl` is set) without a valid invitation token or pending invite cookie. | 401 |
| `invitation-select-provider.html` | A valid invite link was followed and multiple identity providers are configured. The page reads the `.cratis-providers` cookie to render a sign-in button for each available provider. | 200 |
| `invitation-subject-already-exists.html` | The authenticated user's subject is already associated with an existing account during invite exchange (Phase 2). | 409 |
| `invitation-email-unavailable.html` | Email binding is enabled, but the identity provider supplied no authenticated-session email address during invite exchange (Phase 2). | 403 |
| `invitation-email-mismatch.html` | Email binding is enabled, and the identity provider supplied another address or did not report the address as verified during invite exchange (Phase 2). | 403 |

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

### Page assets

Pages can reference stylesheets, images, and other assets.  
Place asset files in the same pages directory — they are served at the `/_pages/` URL prefix.

```html
<!-- inside your custom 404.html -->
<link rel="stylesheet" href="/_pages/styles.css" />
<img src="/_pages/logo.svg" alt="Logo" />
```

---

## No organization page

`no-organization.html` is served with a `403` when a user is signed in but is not associated with any
organization: tenant resolutions are configured, none resolved a tenant, and no lobby redirect applies.
It is a `403` rather than a `401` so a frontend does not take it for "not signed in" and loop back to the
login flow. See [Tenancy](tenancy.md) and [Tenant selection](tenant-selection.md) for how a tenant is resolved.

Override it like any other page: place a `no-organization.html` in the directory that
`Cratis:AuthProxy:PagesPath` points at. The page is served to any caller, so a script that fetches a
protected path such as `/.cratis/me` receives this HTML with a `403`; check the response status before parsing it.

It also carries a **Use another account** action, because one reason to land here is having signed in as the
wrong account at a provider the browser holds several accounts at:

```html
<a class="button primary" href="{{useAnotherAccountUrl}}" {{useAnotherAccountHidden}}>Use another account</a>
```

See [Recovery substitutions](#recovery-substitutions). A replaced page without the tokens renders exactly as
it did before.

---

## Different account page

`account-mismatch.html` is served with a `403` when a [sign-in hand-off](account-hand-off.md) named the
account it expected and the identity provider returned a different one. It is the only refusal whose remedy
is the provider's own account chooser, so the page offers it, and it shows which account signed in and which
was expected.

Its tokens are `{{signedInAccount}}`, `{{signedInAccountHidden}}`, `{{expectedAccount}}`,
`{{expectedAccountHidden}}` and the recovery pair below. Addresses are encoded exactly like the
[invitation email substitutions](#invitation-email-substitutions); the `…Hidden` companion of each becomes the
`hidden` attribute when there is no value to show, so the page stays static and script-free.

---

## Recovery substitutions

`no-organization.html` and `account-mismatch.html` both receive:

| Token | Value |
|---|---|
| `{{useAnotherAccountUrl}}` | A login URL for the provider in question, with `select_account=1` so its chooser is shown, and — on the mismatch page, when the hand-off's envelope disclosed one — the expected account as `login_hint`. Always a same-site relative address; anything else resolves to empty. |
| `{{useAnotherAccountHidden}}` | The `hidden` attribute when no action can be offered, otherwise empty. |

On `no-organization.html` the provider is the one the session itself records, never one the request names. A
session whose provider cannot be read unambiguously gets the page with the action hidden rather than a link
that would start a sign-in nobody asked for.

Use the URL token only inside a quoted `href`. It is written by AuthProxy, HTML-encoded and validated as
same-site relative, so it cannot navigate off-site — but it is still a URL, not display text.

---

## Invitation error pages

Invitation error pages use **full descriptive names** rather than numeric HTTP status codes because
they represent application-level conditions, not generic HTTP errors.

### `invitation-expired.html`

Served when a user follows an `/invite/<token>` link whose JWT has a valid signature but has
passed its `exp` claim. The user should request a fresh invitation.

### `invitation-invalid.html`

Served when the token on an `/invite/<token>` link is malformed, carries an invalid signature,
or cannot be parsed at all. This typically indicates a truncated or otherwise corrupted link.

### `invitation-select-provider.html`

Served when a valid invite link is followed and **two or more** identity providers are configured.
Before serving the page, AuthProxy injects the `.cratis-providers` cookie (see below) so the page
can render a sign-in button for each available provider without an additional HTTP round-trip.

The built-in page reads the cookie with JavaScript and renders one sign-in button per provider.
You can override it with a custom branded version by placing your own `invitation-select-provider.html`
in the configured pages directory.

### `invitation-subject-already-exists.html`

Served during Phase 2 (post-login invite exchange) when the exchange endpoint returns HTTP 409 Conflict,
indicating that the authenticated user's subject is already associated with an existing account.
The user should sign in with their existing account rather than completing the invitation again.

If you prefer to redirect users to a custom URL instead of serving this page, configure
`Invite.SubjectAlreadyExistsUrl` (see [Invitation for Creating Organization](lobby/invitation-for-creating-organization.md#configuration)).

### `invitation-email-unavailable.html`

Served during Phase 2 when `Invite.RequireVerifiedEmail` binds the invitation to its `Invite.EmailClaim` address but the identity provider
supplied no authenticated-session email address. This is not evidence that the invitee used the wrong account;
it means AuthProxy has no address to compare. Customize this page to help the user choose a provider or account
that exposes an address.

### `invitation-email-mismatch.html`

Served during Phase 2 when the provider supplied an address different from the invited address, or did not
report the address as verified.

What counts as unverified depends on the mode. In the legacy unsigned exchange (no `Invite.Attestation`) only
an explicit `email_verified=false` mismatches; an absent claim is forwarded as `null` for the backend to judge,
and OAuth providers do not currently map that claim. With `Invite.Attestation` configured, the completion fails
closed: only a single `email_verified` claim parsing to exactly `true` counts as verified, so a missing,
duplicated, malformed, or non-`true` claim is answered with this page too. See
[Invitation to Organization](lobby/invitation-to-organization.md) for the complete binding behavior.

### Invitation email substitutions

Replacement invitation pages can use these literal tokens in HTML text or quoted attributes:

| Token | Available on | Value |
|---|---|---|
| `{{invitedEmail}}` | `invitation-select-provider.html`, `invitation-email-mismatch.html`, `invitation-email-unavailable.html` | The validated invitation's recipient address, or empty for an invitation without an email recipient. |
| `{{assertedEmail}}` | `invitation-email-mismatch.html` | The provider's single usable email address. Empty when no unambiguous address was supplied; never inferred from a username. On the other invitation pages it is empty. |

For example, a replacement mismatch page can contain:

```html
<p>Invited address: {{invitedEmail}}</p>
<p>Selected account: {{assertedEmail}}</p>
```

Only addresses made of ASCII letters, digits, `.`, `_`, `+`, `-` and `@` are displayed; addresses containing
any other character are replaced with an empty string. Values are still HTML-encoded and display-only: they
do not change verified-email matching or authorize an invitation. They are supplied only for a validated
invitation flow and its correlated callback, not for a bare static-page URL, invalid capability, or unrelated
authentication failure. Use the tokens only in HTML text or quoted attributes, never in unquoted attributes,
event-handler attributes, `<script>` blocks, or `href`/`src` URLs. Pages that omit the tokens keep their existing
content.

---

## Provider info cookie (`.cratis-providers`)

When AuthProxy serves the `invitation-select-provider.html` page it sets a short-lived, **non-HTTP-only**
cookie named `.cratis-providers`.  The cookie value is a URL-encoded JSON array where each element
describes one configured identity provider:

```json
[
  {
    "name": "Microsoft",
    "type": "Microsoft",
    "loginUrl": "/.cratis/login/microsoft"
  },
  {
    "name": "Google",
    "type": "Google",
    "loginUrl": "/.cratis/login/google"
  }
]
```

| Field | Description |
|-------|-------------|
| `name` | Display name of the provider (from `Authentication:OidcProviders[].Name`). |
| `type` | Provider type hint — `Microsoft`, `Google`, `GitHub`, `Apple`, or `Custom`. |
| `loginUrl` | AuthProxy-relative URL that initiates the OIDC/OAuth challenge for the provider. |

A custom `invitation-select-provider.html` page can read this cookie with JavaScript:

```javascript
function getCookie(name) {
    var match = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
    return match ? decodeURIComponent(match[1]) : null;
}

var providers = JSON.parse(getCookie('.cratis-providers') || '[]');
providers.forEach(function(provider) {
    var a = document.createElement('a');
    a.href = provider.loginUrl;
    a.textContent = 'Sign in with ' + provider.name;
    document.getElementById('providers').appendChild(a);
});
```

---

## Tenant not found

`tenant-not-found.html` is served when tenant verification is enabled and the platform reports
that the resolved tenant ID does not exist. See [Tenant verification](tenancy.md#tenant-verification)
for how to configure the verification endpoint.

---

## Tenant selection page

`select-tenant.html` is served when the `Selection` tenant-resolution strategy is configured and no
`.cratis-tenant` cookie is present for the authenticated user.

See [Tenant Selection Page](tenant-selection.md) for:

- `TenantsEndpoint` configuration
- `.cratis-tenants` cookie schema (`id`, `name`)
- `/.cratis/select-tenant` selection callback behavior
- full custom-page example
