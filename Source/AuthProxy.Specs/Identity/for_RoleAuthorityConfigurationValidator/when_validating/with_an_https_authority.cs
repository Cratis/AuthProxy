// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// An absolute HTTPS address with a usable name is a role authority AuthProxy can ask.
/// </summary>
public class with_an_https_authority : given.a_service_with_role_authorities
{
    void Because() => Validate(Authority());

    [Fact] void should_succeed() => _result.Succeeded.ShouldBeTrue();
}
