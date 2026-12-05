---
title: Account Hand-off
description: Carry the account a sign-in is meant for from one application to a host behind AuthProxy, so the host never silently completes as a different account at the same identity provider.
---

# Account Hand-off

When another application hands a signed-in person over to a host behind AuthProxy — an onboarding
proxy sending somebody to the product right after they registered an organization, say — the host
starts its own sign-in. The identity provider still holds the session from moments ago, so the round
trip through `/.cratis/login/{scheme}` completes without any interaction.

That is convenient and, in one browser with one account, invisible. In a browser holding **several**
accounts at the same provider it is a trap: nothing in the authorization request says which account
is expected, so the provider returns whichever one is currently its default. The person arrives at
the host as an account that has no tenant, sees the [no-organization
page](well-known-pages.md#no-organization), and has no idea why — they never saw a chooser. The
account they registered with is untouched; they simply cannot get back to it.

Two things fix that, and they are independent.

| | What it does | What it proves |
| --- | --- | --- |
| [`login_hint`](#name-the-account-per-request) | Asks the provider for one named account | Nothing. It only steers. |
| [Expected-account check](#check-the-account-that-came-back) | Refuses a session for any other account | That this callback is the account a signed envelope named |

The hint alone already removes the silent wrong-account outcome in practice: the provider either
signs the named account in or shows its chooser. The check is what makes it a guarantee rather than
a request.

## Name the account per request

`GET /.cratis/login/{scheme}` accepts two extra parameters:

| Parameter | Meaning |
| --- | --- |
| `login_hint` | The account to steer the provider to — an e-mail address, or the provider's own subject identifier |
| `select_account=1` | Ask the provider to show its account chooser |

```text
GET /.cratis/login/google?returnUrl=%2Fdashboard&login_hint=person.one%40example.com
```

The [provider-selection page](well-known-pages.md#provider-selection-pages) carries both forward to
whichever provider the person picks, exactly as it already carries
[`fresh` and `maxAge`](fresh-authentication.md).

### What each provider type receives

| Provider type | For `login_hint` | For `select_account=1` |
| --- | --- | --- |
| Any OpenID Connect provider (`Google`, `Microsoft`, `Apple`, `CratisIdentity`, a custom OIDC provider) | `login_hint` | `prompt=select_account` |
| `GitHub` | `login` | `prompt=select_account` |
| Any other OAuth provider | nothing | nothing |
| `Code` | nothing — there is no authorization request | nothing |

An OAuth provider other than GitHub is left alone deliberately. AuthProxy does not know its
authorization vocabulary, and guessing a parameter name is a silent protocol error, not a hint. The
`Code` provider has no redirect to a provider at all; prefilling its address page from a hint is not
implemented.

### Bounds, and why a bad hint is refused

A hint must be non-empty, at most 256 characters, carry no leading or trailing whitespace, and use
only ASCII letters, digits and `. _ + - @`. That is the same allow-list AuthProxy already applies to
an address it displays, and it covers an e-mail address, a Google or Entra subject and a GitHub
login.

A hint outside those bounds is answered with `400` and **no sign-in starts**. Dropping it instead
and continuing would put the sign-in straight back into the behaviour the hint exists to end: the
provider returns its default account and nobody is told the hint was ignored.

A hint is never trusted for identity. It is only ever written into an outgoing authorization
request; nothing reads it back as a claim, a subject or a tenant. It is also personal data, so it is
never logged, and it is removed from the challenge state before the session cookie is written.

### Where `prompt` comes from

An authorization request's `prompt` is decided in this order, each step overriding the one before:

1. The provider's static [`AuthorizationParameters`](authentication.md#gating-a-weaker-provider).
2. The request's own `login_hint`.
3. The request's own `select_account=1`, which sends `prompt=select_account`.
4. A required [fresh authentication](fresh-authentication.md), which sends `prompt=login` with
   `max_age`.

Fresh authentication always wins: proving a recent sign-in is a stronger requirement than choosing
an account, and the chooser appears as part of reauthenticating anyway.

## Check the account that came back

With `Cratis:AuthProxy:SignIn:ExpectedAccount` configured, the hand-off may also **name** the
account it expects, in a short-lived signed envelope. A callback that returns a different account
establishes no session at all; the person is answered with
[`account-mismatch.html`](well-known-pages.md#different-account), which says which account signed
in, which was expected, and offers *Use another account*.

```text
GET /.cratis/login/google?returnUrl=%2F&login_hint=person.one%40example.com&expected_account=<compact JWS>
```

### The envelope

A compact RS256 JWS with a `kid` in its header and these claims:

| Claim | Required | Meaning |
| --- | --- | --- |
| `iss` | yes | The configured issuer |
| `aud` | yes | The configured audience |
| `iat` | yes | When it was minted |
| `exp` | yes | When it stops being usable; `exp - iat` must not exceed `MaxLifetime` |
| `jti` | recommended | A unique identifier, for the issuer's own records |
| `purpose` | yes | Exactly `account-hand-off` |
| `provider` | yes | The provider key — the `providerKey` AuthProxy posts to [`SignIn:NotifyUrl`](sign-in.md) |
| `sub` | yes | The provider subject — the `subject` of that same notification |
| `login_hint` | no | The address to steer the provider to and show on the page |

The issuer and the party starting the hand-off already hold `provider` and `sub`: they are the exact
pair AuthProxy posts in its [sign-in notification](sign-in.md), so the application that recorded the
registering account can name it back.

RS256 is the only accepted algorithm, a `kid` is required, and the issuer, audience and lifetime are
all validated with 30 seconds of clock skew. Nothing else is accepted: no unsigned token, no
symmetric signature, no token longer than 4096 characters.

#### Why `purpose`, and not a separate audience

When the envelope is verified through the invitation issuer's trust (below), the invitation metadata
document binds **both** the issuer and the audience, so an envelope verified that way necessarily
names the same audience as an invitation token. The two kinds of token are therefore told apart by
the required `purpose` claim. An invitation token presented as an envelope is refused, and the
reverse too.

#### Replay

There is no replay store, and none is needed. An envelope only ever *constrains* a sign-in — replaying
one grants nothing, it merely insists on the same account again. The bounded lifetime is the whole
control.

### Configure it

```json
{
  "Cratis": {
    "AuthProxy": {
      "SignIn": {
        "ExpectedAccount": {
          "TrustInvitationIssuer": true,
          "MaxLifetime": "00:05:00"
        }
      }
    }
  }
}
```

| Setting | Meaning |
| --- | --- |
| `TrustInvitationIssuer` | Verify with the trust already configured under `Cratis:AuthProxy:Invite` — its `PublicKeyPem`, or its `TokenMetadataUrl` and the keys it publishes. `Issuer` and `Audience` are inherited from `Invite` unless set here. |
| `PublicKeyPem` | Verify with this pinned RSA public key instead, for a hand-off signed by somebody other than the invitation issuer. Requires `Issuer` and `Audience`. |
| `Issuer` | The expected `iss`. |
| `Audience` | The expected `aud`. |
| `MaxLifetime` | The longest lifetime an envelope may claim. Defaults to five minutes; accepts 30 seconds to 15 minutes. |

Exactly one trust source is required. Configuring both, or neither, refuses startup with a message
naming the section — a check that silently accepts every account is worse than no check, because the
deployment believes it is on.

Leave the whole section unset — the default — and no envelope is accepted and nothing is checked.
Every existing sign-in behaves exactly as it did.

A deployment configured through the [application configuration
contract](application-contract.md) switches the check on with the single
`onboarding.expectedAccountCheck` key, which trusts the onboarding issuer already configured there.

### What a mismatch looks like

The callback is answered with `403` and `account-mismatch.html`. Before that:

- **No session is established.** `SignInAsync` is never called, so no session cookie is written, no
  sign-in notification is posted, no credential link or invitation is completed, and tenant
  resolution is never reached. Nothing can land on the no-organization page.
- The transient handshake cookies are cleared, so the retry is not tripped up by them.
- The page is marked `X-Frame-Options: DENY`: it is a sign-in surface.
- The verified expected account is re-sealed into a short-lived, host-only, HTTP-only,
  data-protected cookie (`.cratis-expected-account`, five minutes), and the retry re-binds from it.
  So *Use another account* carries the same check and cannot complete as a *third* wrong account —
  which is what the original incident showed happening. The account's address never travels in the
  retry URL.
- The log line carries the provider scheme and a truncated SHA-256 of each subject. Neither subject
  nor the hint is ever logged in clear.

The cookie is stripped from every request forwarded to a service and deleted on logout.

The retry does not have to be the page's own link. While that cookie is in the browser, a plain navigation that
AuthProxy challenges directly — the case where exactly one provider is configured — carries the same check, so
going back to the site after a refusal cannot sign the wrong account in either. Signing out clears it.

If the binding is present but the callback resolves **no** canonical identity at all, the sign-in is
refused the same way. There is no subject to compare, and a sign-in that cannot be shown to be the
expected account is not it.

### Requirements

The check compares the [canonical federated
identity](authentication.md#canonical-federated-identity), so the provider the hand-off names must
have `CanonicalIdentity` configured. An envelope that names a provider without it — or a provider
other than the one in the route — is refused with `400` rather than honoured loosely.

## Recovery without a hand-off

A person who arrives with no hint at all and resolves to no tenant still sees the no-organization
page, which now offers *Use another account* too. The link challenges the provider the session itself
records, with `select_account=1`. A session whose provider cannot be read gets the page with the
action hidden rather than a link that cannot work.

## The other half of the hand-off

AuthProxy can only steer on what it is given. The companion change in
[Cratis/Ante#272](https://github.com/Cratis/Ante/issues/272) is what passes the registering account
through the host redirect — the `login_hint`, and the envelope when the check is on. Without it the
host receives nothing to steer on and the behaviour is unchanged.

## What this does and does not prove

- A verified envelope proves that the configured issuer, recently, named this provider and subject.
  It proves nothing about the person, their tenant, or their authorization.
- A match proves that the account the provider returned is the account the envelope named. It does
  not grant that account anything; every existing admission, tenant and authorization check still
  runs afterwards.
- A hint proves nothing at all. It is a request to the provider, and the provider may ignore it.
  That is exactly why the check exists separately.
