// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_IdentityAuthorizationCache.when_reusing_a_version_2_record;

/// <summary>
/// A deployment without role sources keeps accepting the records the previous release sealed.
/// </summary>
public class and_no_roles_are_expected : given.a_version_2_record
{
    bool _result;

    void Because() => _result = _cache.IsAuthorized(_context, _principal, TenantId);

    [Fact] void should_accept_the_record() => _result.ShouldBeTrue();
}
