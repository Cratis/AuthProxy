// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountConfigurationValidator;

/// <summary>
/// Specifies that a half-configured expected-account check refuses to start. Starting would accept every account
/// instead and the deployment would believe the check was on.
/// </summary>
public class when_the_trust_is_ambiguous_or_absent : Specification
{
    const string PublicKey = "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----";

    readonly ExpectedAccountConfigurationValidator _validator = new();

    [Fact] void should_accept_a_deployment_that_configures_nothing() => Validate(null).Succeeded.ShouldBeTrue();

    [Fact]
    void should_accept_the_invitation_issuers_trust() =>
        Validate(new C.ExpectedAccount { TrustInvitationIssuer = true }, Invite()).Succeeded.ShouldBeTrue();

    [Fact]
    void should_accept_its_own_pinned_key() =>
        Validate(new C.ExpectedAccount { PublicKeyPem = PublicKey, Issuer = "urn:iss", Audience = "urn:aud" }).Succeeded.ShouldBeTrue();

    [Fact]
    void should_refuse_two_trust_sources() =>
        Validate(new C.ExpectedAccount { TrustInvitationIssuer = true, PublicKeyPem = PublicKey }, Invite()).Failures
            .ShouldContain(_ => _.Contains("exactly one trust source", StringComparison.Ordinal));

    [Fact]
    void should_refuse_no_trust_source() =>
        Validate(new C.ExpectedAccount { Issuer = "urn:iss", Audience = "urn:aud" }).Failures
            .ShouldContain(_ => _.Contains("exactly one trust source", StringComparison.Ordinal));

    [Fact]
    void should_refuse_inheriting_a_trust_that_is_not_configured() =>
        Validate(new C.ExpectedAccount { TrustInvitationIssuer = true }).Failures
            .ShouldContain(_ => _.Contains("TrustInvitationIssuer requires", StringComparison.Ordinal));

    [Fact]
    void should_refuse_a_pinned_key_without_an_issuer() =>
        Validate(new C.ExpectedAccount { PublicKeyPem = PublicKey, Audience = "urn:aud" }).Failures
            .ShouldContain(_ => _.Contains("Issuer is required", StringComparison.Ordinal));

    [Fact]
    void should_refuse_a_pinned_key_without_an_audience() =>
        Validate(new C.ExpectedAccount { PublicKeyPem = PublicKey, Issuer = "urn:iss" }).Failures
            .ShouldContain(_ => _.Contains("Audience is required", StringComparison.Ordinal));

    [Fact]
    void should_refuse_an_invitation_trust_that_names_no_issuer() =>
        Validate(new C.ExpectedAccount { TrustInvitationIssuer = true }, new C.Invite { PublicKeyPem = PublicKey }).Failures
            .ShouldContain(_ => _.Contains("Issuer is required", StringComparison.Ordinal));

    [Theory]
    [InlineData(0)]
    [InlineData(29)]
    [InlineData(901)]
    public void should_refuse_a_lifetime_outside_the_bound(int seconds) =>
        Validate(new C.ExpectedAccount { TrustInvitationIssuer = true, MaxLifetime = TimeSpan.FromSeconds(seconds) }, Invite()).Failures
            .ShouldContain(_ => _.Contains("MaxLifetime", StringComparison.Ordinal));

    static C.Invite Invite() => new()
    {
        TokenMetadataUrl = "https://lobby.example.com/.well-known/ante/invitation-token",
        Issuer = "urn:cratis:ante:test",
        Audience = "urn:cratis:ante:test:lobby"
    };

    ValidateOptionsResult Validate(C.ExpectedAccount? expected, C.Invite? invite = null) =>
        _validator.Validate(null, new C.AuthProxy { Invite = invite, SignIn = new C.SignIn { ExpectedAccount = expected } });
}
