<!-- Copyright (c) Cratis. All rights reserved. -->
<!-- Licensed under the MIT license. See LICENSE file in the project root for full license information. -->

# Published Identity vectors in AuthProxy specs

`AuthProxy.Specs` reads the [Identity contract-vector bundle 1.0.0](https://github.com/Cratis/Identity/releases/tag/vectors/identity-contract-vectors/v1.0.0)
from the checked-in archive. The [pin](identity-contract-vectors.pin.json) records the release URL, archive SHA-256, and root manifest SHA-256.
The specs verify all 363 inventoried members without extracting files or contacting GitHub. Integrity checks do not establish conformance.

## Cases replayed from the bundle

The MCP credential suite executes the following 29 gateway cases from **each** of the two nested MCP inputs: base **2.0.0** and overlay **2.1.0** (both inside bundle **1.0.0**). It reads each version's inputs and IDs independently. The three test routes are `/pat`, `/oauth`, and `/both`, selected by the published case's profile; overlay OAuth routes use the `direct-mcp` audience. Tests cover branch selection, refusal without forwarding, challenges, and proof enforcement at `BearerRouteMiddleware`. JWT signing keys and PATs are synthetic test fixtures.

| Surface | Case IDs in both versions |
| --- | --- |
| PAT-only | `pat-only-missing-credential`, `pat-only-no-oauth-discovery`, `pat-only-accepts-pat`, `pat-only-rejects-oauth` |
| OAuth-only | `oauth-only-missing-credential`, `oauth-only-accepts-oauth`, `oauth-only-rejects-pat`, `oauth-only-audience-mismatch`, `oauth-only-scope-step-up` |
| Combined | `combined-accepts-pat`, `combined-accepts-oauth`, `combined-missing-credential`, `combined-invalid-pat-no-fallback`, `combined-audience-mismatch-no-fallback`, `combined-scope-step-up` |
| Policy and errors | `oauth-scopes-do-not-grant-product-roles`, `mcp-errors-never-redirect`, `unknown-bearer-rejected-before-verification`, `cookie-plus-bearer-is-ambiguous`, `multiple-credentials-rejected`, `query-credential-rejected` |
| Sender constraints | `unbound-client-does-not-require-dpop`, `bound-token-requires-proof`, `bound-token-requires-matching-key`, `dpop-rejects-replayed-jti`, `dpop-requires-matching-target`, `dpop-requires-matching-token-hash`, `dpop-requires-fresh-iat`, `dpop-requires-matching-method` |

The sibling bound-token spec also uses the base `bound-token-requires-proof` case on routes without DPoP enabled. The other 19 MCP cases in each version have external owners and reasons in [PublishedVectorOwnership.cs](PublishedVectorOwnership.cs). The overlay's nine catalog cases are accounted for separately and are not executed.

From the separate Identity DPoP contract, only `identity-dpop-v1/missing-proof.json` is replayed directly: a DPoP presentation with no proof must fail at the gateway with the published status and challenge and must not forward or reserve a proof ID. The other 24 are not replayed from these files.

## Forwarded identity and coverage gaps

The [forwarded identity fixture](../ForwardedIdentity/for_V2/Fixtures/README.md) remains pinned to Arc, not to the Identity bundle. The inventory spec compares all 220 names, inputs, envelopes, signing inputs, and expected outcome/reason pairs against the Identity export. The existing suite signs the 33 `accept` cases and checks the 110 rejections that apply to the producer (`headers`, `bounds`, `request`, `metadata`, `identity`, `credential`). Its 220-case outcome check uses a test-only receiver; it does not establish production receiver behavior, transport, freshness, or replay conformance.

The [ownership ledger](identity-contract-vector-ownership.json) separates support files, gateway MCP inputs, exact standalone case IDs (filenames without `.json`), and other aggregate files (zero-based case indices). `gap` means an AuthProxy surface is relevant but has no replay of that bundle case. For standalone folders, the default applies to all members except the listed overrides; for aggregate files, the `external` explanation applies to indices not listed as gaps. The scope-catalog inputs (both base and overlay) use manifest IDs for the overlay: `direct-read-allowed`, `direct-write-role-denied`, `studio-audience-denied`, `direct-scope-catalog-denied`, and `stage-audience-denied` are receiver coverage gaps; `wildcard-scope-denied`, `admin-scope-denied`, `consent-not-widened`, and `exchange-without-mapping-denied` are authorization-server concerns. This pin does not close those gaps or establish bundle-wide conformance.

## Refresh the pin

Download the [archive and SHA-256 sidecar](https://github.com/Cratis/Identity/releases/tag/vectors/identity-contract-vectors/v1.0.0) into ignored scratch space. For this version, from the repo root:

```sh
mkdir -p .ai-work/identity-vectors
(
  cd .ai-work/identity-vectors
  gh release download vectors/identity-contract-vectors/v1.0.0 --repo Cratis/Identity --pattern 'identity-contract-vectors-1.0.0.tar.gz*'
  shasum -a 256 -c identity-contract-vectors-1.0.0.tar.gz.sha256
)
```

Confirm the archive and embedded manifest hashes against the pin before using the bytes. To move to a later release, use its immutable tag and digests, update the readers and ownership ledger for its cases, and run `AuthProxy.Specs`. Commit the verified archive verbatim, not loose extracted vectors or a rebuilt archive.
