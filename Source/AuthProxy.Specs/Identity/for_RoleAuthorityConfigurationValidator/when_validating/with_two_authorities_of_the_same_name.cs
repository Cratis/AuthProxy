// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// Logs and telemetry report an authority by its name, so the authorities of one service need names that differ in more than casing.
/// </summary>
public class with_two_authorities_of_the_same_name : given.a_service_with_role_authorities
{
    void Because() => Validate(Authority(name: "identity"), Authority("https://other.example.com/me", "Identity"));

    [Fact] void should_fail() => _result.Failed.ShouldBeTrue();
}
