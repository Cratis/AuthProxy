---
title: Upgrading
description: Review AuthProxy upgrade changes to identity verification, tenant and service headers, session providers and upstream forwarding before deploying.
---

Notes on releases that change what an unchanged configuration does.

| Change | Summary |
|--------|---------|
| [Anonymous paths require a canonical path by default](anonymous-paths-require-a-canonical-path.md) | From 4.0, a request for an anonymous path whose path is not canonical receives `404` unless `RequireCanonicalAnonymousPaths` is set to `false`. |
| [Operator guide, 2.42 to 2.52](operator-guide-2-42-to-2-52.md) | Version-by-version settings to set or opt into, including trusted proxies, backend TLS, credential binding, external token tenant binding and on-behalf options. |
| [Identity verification is required by default](identity-verification-required-by-default.md) | A service that has a backend is now verified by its `/.cratis/me` answer, and anything but an explicit positive denies. |
| [Tenant and service headers follow Arc](tenant-and-service-headers.md) | Both current and legacy tenant and service headers are forwarded during the transition; legacy forwarding is deprecated, and client-supplied tenant headers are stripped. |
| [Selected tenant and upstream headers](selected-tenant-and-upstream-headers.md) | A selected tenant is confirmed for the signed-in account, services stop receiving AuthProxy's own cookies, and the caller's `Authorization` header is removed on session requests unless `CallerAuthorizationHeader` is `Forward`. |
| [Sessions record the sign-in provider](sessions-record-the-sign-in-provider.md) | Accounts from providers without canonical identity are told apart by provider and subject; with several providers configured, older sessions from such providers end once. |
| [Role authorities](role-authorities.md) | Services can take roles from role authorities such as Cratis Identity; nothing changes until a service configures one, and sealed authorization records move to version 3. |
