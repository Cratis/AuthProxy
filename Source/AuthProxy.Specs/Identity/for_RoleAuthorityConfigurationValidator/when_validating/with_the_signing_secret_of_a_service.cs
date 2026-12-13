// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_RoleAuthorityConfigurationValidator.when_validating;

/// <summary>
/// Whoever holds a signing key can present an identity to every destination that trusts it, so an authority never
/// shares the secret its service verifies with.
/// </summary>
public class with_the_signing_secret_of_a_service : given.a_service_with_role_authorities
{
    static readonly string _secret = Convert.ToBase64String(Enumerable.Range(1, 32).Select(_ => (byte)_).ToArray());

    void Establish() => _config.Services["main"].ForwardedIdentity = new C.ForwardedIdentitySigning { Audience = "main", KeyId = "main-key", SecretBase64 = _secret };

    void Because()
    {
        var authority = Authority();
        authority.ForwardedIdentity = new C.ForwardedIdentitySigning { Audience = "identity", KeyId = "identity-key", SecretBase64 = _secret };
        Validate(authority);
    }

    [Fact] void should_fail() => _result.Failed.ShouldBeTrue();
}
