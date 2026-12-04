// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountEnvelopeValidator;

/// <summary>
/// Specifies that every envelope the configured issuer did not mint, in the shape the hand-off contract names, within
/// its bounded lifetime, is refused. An accepted forgery would let anyone pin a sign-in to an account of their choosing.
/// </summary>
public class when_the_envelope_is_not_trustworthy : given.an_expected_account_issuer
{
    [Fact] async Task should_refuse_another_signers_key() => (await Verify(new EnvelopeOverrides { SignWithUntrustedKey = true })).ShouldBeNull();
    [Fact] async Task should_refuse_another_issuer() => (await Verify(new EnvelopeOverrides { Issuer = "urn:cratis:ante:other" })).ShouldBeNull();
    [Fact] async Task should_refuse_another_audience() => (await Verify(new EnvelopeOverrides { Audience = "urn:cratis:ante:test:elsewhere" })).ShouldBeNull();
    [Fact] async Task should_refuse_an_expired_envelope() => (await Verify(new EnvelopeOverrides { IssuedAt = DateTime.UtcNow.AddMinutes(-30), Lifetime = TimeSpan.FromMinutes(2) })).ShouldBeNull();
    [Fact] async Task should_refuse_a_lifetime_beyond_the_bound() => (await Verify(new EnvelopeOverrides { Lifetime = TimeSpan.FromHours(1) })).ShouldBeNull();
    [Fact] async Task should_refuse_a_missing_purpose() => (await Verify(new EnvelopeOverrides { Purpose = null })).ShouldBeNull();
    [Fact] async Task should_refuse_another_purpose() => (await Verify(new EnvelopeOverrides { Purpose = "invitation" })).ShouldBeNull();
    [Fact] async Task should_refuse_a_missing_provider() => (await Verify(new EnvelopeOverrides { Provider = null })).ShouldBeNull();
    [Fact] async Task should_refuse_a_missing_subject() => (await Verify(new EnvelopeOverrides { Subject = null })).ShouldBeNull();
    [Fact] async Task should_refuse_a_malformed_hint() => (await Verify(new EnvelopeOverrides { Hint = "person@example.com\r\nX-Injected: 1" })).ShouldBeNull();
    [Fact] async Task should_refuse_an_over_long_subject() => (await Verify(new EnvelopeOverrides { Subject = new string('9', 257) })).ShouldBeNull();
    [Fact] async Task should_refuse_an_unsigned_envelope() => (await _validator.Validate(Unsigned(), CancellationToken.None)).ShouldBeNull();
    [Fact] async Task should_refuse_a_symmetrically_signed_envelope() => (await _validator.Validate(SymmetricallySigned(), CancellationToken.None)).ShouldBeNull();
    [Fact] async Task should_refuse_an_envelope_without_a_key_identifier() => (await _validator.Validate(WithoutAKeyIdentifier(), CancellationToken.None)).ShouldBeNull();
    [Fact] async Task should_refuse_an_over_long_envelope() => (await _validator.Validate(new string('a', ExpectedAccountEnvelopeValidator.MaximumLength + 1), CancellationToken.None)).ShouldBeNull();
    [Fact] async Task should_refuse_nothing_at_all() => (await _validator.Validate(string.Empty, CancellationToken.None)).ShouldBeNull();
    [Fact] async Task should_refuse_something_that_is_not_a_token() => (await _validator.Validate("not-a-token", CancellationToken.None)).ShouldBeNull();

    [Fact]
    async Task should_refuse_a_pinned_key_that_is_not_configured()
    {
        var envelope = Mint();
        _config.SignIn!.ExpectedAccount!.PublicKeyPem = string.Empty;

        (await _validator.Validate(envelope, CancellationToken.None)).ShouldBeNull();
    }

    Task<ExpectedAccount?> Validate(string envelope) => _validator.Validate(envelope, CancellationToken.None);

    Task<ExpectedAccount?> Verify(EnvelopeOverrides overrides) => Validate(Mint(overrides));

    string Unsigned() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = Issuer,
        Audience = Audience,
        IssuedAt = DateTime.UtcNow,
        Expires = DateTime.UtcNow.AddMinutes(2),
        Claims = Claims()
    });

    string SymmetricallySigned()
    {
        var secret = new byte[32];
        RandomNumberGenerator.Fill(secret);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            IssuedAt = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddMinutes(2),
            Claims = Claims(),
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(secret) { KeyId = "hand-off-key" }, SecurityAlgorithms.HmacSha256)
        });
    }

    string WithoutAKeyIdentifier() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = Issuer,
        Audience = Audience,
        IssuedAt = DateTime.UtcNow,
        Expires = DateTime.UtcNow.AddMinutes(2),
        Claims = Claims(),
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(_key), SecurityAlgorithms.RsaSha256)
    });

    static Dictionary<string, object> Claims() => new()
    {
        [ExpectedAccountEnvelopeValidator.PurposeClaim] = ExpectedAccountEnvelopeValidator.HandOffPurpose,
        [ExpectedAccountEnvelopeValidator.ProviderClaim] = ProviderKey,
        ["sub"] = Subject
    };
}
