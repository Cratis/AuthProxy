// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountEnvelopeValidator.given;

/// <summary>
/// A deployment whose hand-off envelopes are verified against one pinned RSA key, with a second key nobody trusts.
/// </summary>
public class an_expected_account_issuer : Specification
{
    protected const string Issuer = "urn:cratis:ante:test";
    protected const string Audience = "urn:cratis:ante:test:host";
    protected const string ProviderKey = "google";
    protected const string Subject = "109876543210987654321";
    protected const string Hint = "person.one@example.com";

    protected RSA _key;
    protected RSA _otherKey;
    protected ExpectedAccountEnvelopeValidator _validator;
    protected C.AuthProxy _config;

    void Establish()
    {
        _key = RSA.Create(2048);
        _otherKey = RSA.Create(2048);
        _config = new C.AuthProxy
        {
            SignIn = new C.SignIn
            {
                ExpectedAccount = new C.ExpectedAccount
                {
                    PublicKeyPem = _key.ExportSubjectPublicKeyInfoPem(),
                    Issuer = Issuer,
                    Audience = Audience
                }
            }
        };

        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(_ => _config);
        _validator = new ExpectedAccountEnvelopeValidator(monitor, new ServiceCollection().BuildServiceProvider());
    }

    void Destroy()
    {
        _key.Dispose();
        _otherKey.Dispose();
    }

    /// <summary>
    /// Mints an envelope, by default exactly as the hand-off contract names it.
    /// </summary>
    /// <param name="envelope">What to change about the envelope.</param>
    /// <returns>The compact JWS.</returns>
    protected string Mint(EnvelopeOverrides? envelope = null)
    {
        var overrides = envelope ?? new EnvelopeOverrides();
        var issuedAt = overrides.IssuedAt ?? DateTime.UtcNow.AddSeconds(-5);
        var claims = new Dictionary<string, object>
        {
            ["jti"] = Guid.NewGuid().ToString("N")
        };
        if (overrides.Purpose is not null) claims[ExpectedAccountEnvelopeValidator.PurposeClaim] = overrides.Purpose;
        if (overrides.Provider is not null) claims[ExpectedAccountEnvelopeValidator.ProviderClaim] = overrides.Provider;
        if (overrides.Subject is not null) claims["sub"] = overrides.Subject;
        if (overrides.Hint is not null) claims[ExpectedAccountEnvelopeValidator.LoginHintClaim] = overrides.Hint;

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = overrides.Issuer,
            Audience = overrides.Audience,
            IssuedAt = issuedAt,
            NotBefore = issuedAt,
            Expires = issuedAt + overrides.Lifetime,
            Claims = claims,
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(overrides.SignWithUntrustedKey ? _otherKey : _key) { KeyId = "hand-off-key" },
                overrides.Algorithm)
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    /// <summary>
    /// Describes one envelope, defaulting to a well-formed hand-off.
    /// </summary>
    protected sealed record EnvelopeOverrides
    {
        public string? Issuer { get; init; } = an_expected_account_issuer.Issuer;

        public string? Audience { get; init; } = an_expected_account_issuer.Audience;

        public string? Purpose { get; init; } = ExpectedAccountEnvelopeValidator.HandOffPurpose;

        public string? Provider { get; init; } = ProviderKey;

        public string? Subject { get; init; } = an_expected_account_issuer.Subject;

        public string? Hint { get; init; } = an_expected_account_issuer.Hint;

        public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(2);

        public DateTime? IssuedAt { get; init; }

        public bool SignWithUntrustedKey { get; init; }

        public string Algorithm { get; init; } = SecurityAlgorithms.RsaSha256;
    }
}
