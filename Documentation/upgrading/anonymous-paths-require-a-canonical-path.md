---
title: Anonymous paths require a canonical path by default
description: RequireCanonicalAnonymousPaths now defaults to true in AuthProxy 4.0. This note lists which requests now receive 404 and how to keep the previous behavior.
---

`Cratis:AuthProxy:RequireCanonicalAnonymousPaths` now defaults to `true`. It used to default to `false`.

This changes what an unchanged configuration answers, so it ships in a major release, 4.0.

## Why

An [anonymous path](../configuration/services.md#anonymous-paths) is matched on the request path. A path
can be spelled so that AuthProxy and the service behind it read it differently: with a percent-encoded
slash, a dot segment or an empty segment. A request can then match a path AuthProxy serves without a
session and still be answered by another endpoint of the service. With the check on, AuthProxy answers such
a request itself and forwards nothing.

## What this affects

Only requests that match one of a service's `AnonymousPaths`. Requests with a session, bearer routes and
services without anonymous paths are unaffected.

For those requests, a path that is not canonical now receives `404` from AuthProxy instead of being
forwarded. A path is not canonical when it has:

| In the path | Example |
|-------------|---------|
| A percent-encoded character | `/webhooks/a%20b`, `/public%2Fadmin`, `/h%65alth` |
| A `.` or `..` segment | `/public/../admin`, `/public/./health` |
| An empty segment | `/public//health` |
| A non-ASCII character, a backslash or a `;` path parameter | `/públic`, `/a\b`, `/a;b` |
| A segment ending in `.` | `/files/release.` |

The query string is not part of the check. The full rule is in
[anonymous paths](../configuration/services.md#anonymous-paths).

An anonymous path declared with a segment ending in `.` can no longer be reached. AuthProxy names each one
in a warning at startup.

## What to do

A deployment that already sets `RequireCanonicalAnonymousPaths` to `true` changes nothing.

Otherwise, before upgrading, look for the warning `received a request without a verifiable canonical path`
in the logs of the version you run. It names each anonymous route that received such a request. Change those
callers to send canonical paths: for example an identifier in a webhook URL that holds a space or a slash
belongs in the query string or the body.

To keep the previous behavior while callers are being changed:

```json
{
  "Cratis": {
    "AuthProxy": {
      "RequireCanonicalAnonymousPaths": false
    }
  }
}
```
