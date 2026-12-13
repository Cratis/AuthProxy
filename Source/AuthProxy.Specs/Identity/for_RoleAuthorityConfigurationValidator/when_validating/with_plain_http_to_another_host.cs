// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// The authority receives the forwarded identity of every caller, so it is not asked over plain HTTP outside development.
/// </summary>
public class with_plain_http_to_another_host : given.a_service_with_role_authorities
{
    void Because() => Validate(Authority("http://identity.example.com/.cratis/access/product/me"));

    [Fact] void should_fail() => _result.Failed.ShouldBeTrue();
}
