// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_IdentityAuthorizationCache.when_reusing_a_version_2_record;

/// <summary>
/// A record sealed before role authorities says nothing about roles, so once a service has role sources it cannot stand
/// in for resolving them.
/// </summary>
public class and_roles_are_expected : given.a_version_2_record
{
    bool _result;

    void Because() => _result = _cache.IsAuthorized(_context, _principal, TenantId, "roles-digest");

    [Fact] void should_not_accept_the_record() => _result.ShouldBeFalse();
}
