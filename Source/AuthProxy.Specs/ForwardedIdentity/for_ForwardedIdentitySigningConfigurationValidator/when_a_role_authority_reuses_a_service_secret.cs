// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentitySigningConfigurationValidator;

/// <summary>
/// Whoever holds a signing key can present an identity to every destination that trusts it, so an authority never
/// shares the secret its service verifies with.
/// </summary>
public class when_a_role_authority_reuses_a_service_secret : given.a_signing_configuration
{
    void Establish() => configuration.Services["main"].RoleAuthorities =
    [
        new()
        {
            Name = "identity",
            Url = "https://identity.test/access/main/me",
            ForwardedIdentity = new() { Audience = "identity", KeyId = "identity-key", SecretBase64 = settings.SecretBase64 }
        }
    ];

    void Because() => Validate();

    [Fact] void should_fail() => result.Failed.ShouldBeTrue();
}
