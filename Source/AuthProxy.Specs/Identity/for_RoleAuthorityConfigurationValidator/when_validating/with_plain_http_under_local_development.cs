// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// Under the local development profile an authority may run in a neighbouring container over plain HTTP.
/// </summary>
public class with_plain_http_under_local_development : given.a_service_with_role_authorities
{
    void Establish() => _config.Profile = C.DeploymentProfile.LocalDevelopment;

    void Because() => Validate(Authority("http://identity:8080/.cratis/access/product/me"));

    [Fact] void should_succeed() => _result.Succeeded.ShouldBeTrue();
}
