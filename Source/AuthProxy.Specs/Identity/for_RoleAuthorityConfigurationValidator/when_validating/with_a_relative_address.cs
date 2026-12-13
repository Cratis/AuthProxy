// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// An authority must be an absolute address; a relative one names nothing AuthProxy could ask.
/// </summary>
public class with_a_relative_address : given.a_service_with_role_authorities
{
    void Because() => Validate(Authority("/.cratis/access/product/me"));

    [Fact] void should_fail() => _result.Failed.ShouldBeTrue();
}
