---
title: Role authorities
description: Services can take roles from role authorities such as Cratis Identity; nothing changes until a service configures one, and sealed authorization records move to version 3.
---

## Roles from role authorities

A service can now list [role authorities](../configuration/services.md#role-authorities): endpoints AuthProxy asks
which roles a caller has for that service, such as the access-control endpoint of Cratis Identity. Their roles are
added to the session's own roles and forwarded in `x-ms-client-principal` to that service only, for browser
sessions and bearer routes alike.

### What stays the same

- A deployment that configures no `RoleAuthorities` forwards exactly the roles it forwarded before: the identity
  provider's roles plus `anonymous` and `authenticated`.
- A service's own `/.cratis/me` still never grants a role, unless the service sets `TrustServiceRoles: true`.
- A bearer token still never grants a role by itself.
- The readable `.cratis-identity` cookie never carries the roles an authority grants.

### What changes for every deployment

- The sealed `.cratis-identity-authorization` record is now written as version 3, which carries a digest of the
  granted roles. Version 2 records issued before the upgrade keep being accepted until they expire, as long as no
  service has role authorities. After a rollback to an earlier release, version 3 records are not recognized, so
  each caller is verified once more against the services' `/.cratis/me` and a new record is written.
- A Required role authority counts among the verifiers a record was issued under. Adding one, or switching an
  authority between `BestEffort` and `Required`, makes every existing record resolve once more.

### Before you add a role authority

- **Revocation latency.** Granted roles are remembered on the server for `Session:IdentityRevalidationInterval`
  (ten minutes by default). A role withdrawn at the authority can keep being forwarded for up to that long. Lower
  the interval, or set it to zero to ask the authorities on every request, if that is too long.
- **Several replicas.** The roles are remembered per AuthProxy instance. A request that reaches an instance which
  does not hold the caller's roles resolves the caller again, including the services' `/.cratis/me`, so expect more
  identity traffic right after a deployment or when requests move between replicas.
- **Signing.** An authority signs with its own `ForwardedIdentity` settings, never the service's. AuthProxy
  refuses to start if an authority reuses a service's signing secret.
- **Addresses.** An authority must be reached over HTTPS, except on a loopback address or under the
  `LocalDevelopment` profile, and AuthProxy refuses to start otherwise.
