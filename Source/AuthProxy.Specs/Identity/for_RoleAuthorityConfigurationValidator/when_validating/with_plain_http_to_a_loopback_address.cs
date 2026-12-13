// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// Plain HTTP stays possible for an authority on the same machine.
/// </summary>
public class with_plain_http_to_a_loopback_address : given.a_service_with_role_authorities
{
    void Because() => Validate(Authority("http://localhost:5100/.cratis/access/product/me"));

    [Fact] void should_succeed() => _result.Succeeded.ShouldBeTrue();
}
