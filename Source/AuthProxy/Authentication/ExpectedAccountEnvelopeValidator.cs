// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Cratis.AuthProxy.Invites;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Verifies a hand-off's expected-account envelope with a pinned RSA key or the invitation issuer's published keys.
/// </summary>
/// <param name="config">The current auth proxy configuration.</param>
/// <param name="services">The services the invitation issuer's published keys are resolved from.</param>
/// <remarks>
/// Modelled on <see cref="InviteTokenValidator"/> and deliberately as strict: RS256 only, a key identifier required,
/// the issuer, audience and lifetime validated, and the claim set the hand-off contract names required in full. The
/// envelope is told apart from an invitation token by its <see cref="PurposeClaim"/>, because verifying through the
/// invitation trust means it necessarily names the same issuer and audience as an invitation token.
/// <para>
/// <see cref="IInvitationTokenKeys"/> is resolved when it is needed rather than injected, because the invite services
/// are registered separately from the authentication services and a deployment that configures no hand-off never
/// reaches them.
/// </para>
/// </remarks>
public class ExpectedAccountEnvelopeValidator(IOptionsMonitor<C.AuthProxy> config, IServiceProvider services) : IExpectedAccountEnvelopeValidator
{
    /// <summary>The claim naming what the envelope is for.</summary>
    public const string PurposeClaim = "purpose";

    /// <summary>The only accepted value of <see cref="PurposeClaim"/>.</summary>
    public const string HandOffPurpose = "account-hand-off";

    /// <summary>The claim naming the provider key the hand-off expects.</summary>
    public const string ProviderClaim = "provider";

    /// <summary>The claim naming the optional provider login hint.</summary>
    public const string LoginHintClaim = "login_hint";

    /// <summary>The longest envelope read at all, so an oversized value is refused before any parsing.</summary>
    public const int MaximumLength = 4096;

    /// <summary>The longest provider key or subject accepted, matching what a provider actually issues.</summary>
    internal const int MaximumClaimLength = 256;

    static readonly TimeSpan _clockSkew = TimeSpan.FromSeconds(30);

    /// <inheritdoc/>
    public async Task<ExpectedAccount?> Validate(string envelope, CancellationToken cancellationToken)
    {
        var proxy = config.CurrentValue;
        var expected = proxy.SignIn?.ExpectedAccount;
        if (expected is null || string.IsNullOrEmpty(envelope) || envelope.Length > MaximumLength)
        {
            return null;
        }

        var jwt = ReadToken(envelope);
        if (jwt is null)
        {
            return null;
        }

        var parameters = await CreateValidationParameters(proxy, expected, jwt.Kid, cancellationToken);
        if (parameters is null)
        {
            return null;
        }

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(envelope, parameters);
        return result.IsValid && result.SecurityToken is JsonWebToken validated ? Read(validated, expected) : null;
    }

    static JsonWebToken? ReadToken(string envelope)
    {
        try
        {
            var jwt = new JsonWebTokenHandler().ReadJsonWebToken(envelope);
            return string.Equals(jwt.Alg, InvitationTokenKeys.Algorithm, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(jwt.Kid) ? jwt : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    static ExpectedAccount? Read(JsonWebToken jwt, C.ExpectedAccount expected)
    {
        if (!TryGetClaim(jwt, PurposeClaim, out var purpose) || !string.Equals(purpose, HandOffPurpose, StringComparison.Ordinal))
        {
            return null;
        }

        if (!TryGetClaim(jwt, ProviderClaim, out var provider) || !TryGetClaim(jwt, "sub", out var subject))
        {
            return null;
        }

        // A lifetime the issuer chose is not the deployment's to trust: the whole replay control is that the window
        // the envelope may constrain a sign-in in is short, so one claiming a longer window is refused outright.
        if (jwt.IssuedAt == DateTime.MinValue || jwt.ValidTo == DateTime.MinValue || jwt.ValidTo - jwt.IssuedAt > expected.MaxLifetime)
        {
            return null;
        }

        var hint = TryGetClaim(jwt, LoginHintClaim, out var disclosed) ? disclosed : string.Empty;
        if (hint.Length > 0 && !LoginHintChallenge.IsWellFormed(hint))
        {
            return null;
        }

        return new ExpectedAccount(provider, subject, hint);
    }

    static bool TryGetClaim(JsonWebToken jwt, string type, out string value)
    {
        var claims = jwt.Claims.Where(_ => _.Type == type).ToArray();
        value = claims.Length == 1 ? claims[0].Value : string.Empty;
        return claims.Length == 1
            && !string.IsNullOrWhiteSpace(value)
            && value.Length <= MaximumClaimLength
            && string.Equals(value, value.Trim(), StringComparison.Ordinal);
    }

    static string Inherit(string configured, string? inherited, bool mayInherit) =>
        !string.IsNullOrEmpty(configured) ? configured : mayInherit ? inherited ?? string.Empty : string.Empty;

    static IList<SecurityKey>? PinnedKey(string publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem))
        {
            return null;
        }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(publicKeyPem);
            return [new RsaSecurityKey(rsa.ExportParameters(false))];
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return null;
        }
    }

    async Task<TokenValidationParameters?> CreateValidationParameters(C.AuthProxy proxy, C.ExpectedAccount expected, string kid, CancellationToken cancellationToken)
    {
        var keys = expected.TrustInvitationIssuer
            ? await InvitationKeys(proxy.Invite, kid, cancellationToken)
            : PinnedKey(expected.PublicKeyPem);
        if (keys is null)
        {
            return null;
        }

        var issuer = Inherit(expected.Issuer, proxy.Invite?.Issuer, expected.TrustInvitationIssuer);
        var audience = Inherit(expected.Audience, proxy.Invite?.Audience, expected.TrustInvitationIssuer);
        if (string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(audience))
        {
            return null;
        }

        return new TokenValidationParameters
        {
            IssuerSigningKeys = keys,

            // Only the keys resolved above are ever tried — the one the metadata document publishes under the
            // envelope's own key identifier, or the single pinned key, which carries no identifier of its own.
            TryAllIssuerSigningKeys = true,
            ValidAlgorithms = [InvitationTokenKeys.Algorithm],
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateIssuerSigningKey = true,
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            ClockSkew = _clockSkew
        };
    }

    async Task<IList<SecurityKey>?> InvitationKeys(C.Invite? invite, string kid, CancellationToken cancellationToken)
    {
        if (invite is null)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(invite.TokenMetadataUrl))
        {
            return PinnedKey(invite.PublicKeyPem);
        }

        if (services.GetService<IInvitationTokenKeys>() is not { } tokenKeys)
        {
            return null;
        }

        var keys = await tokenKeys.GetSigningKeys(invite, cancellationToken);
        if (keys is null || !keys.TryGetValue(kid, out var key))
        {
            keys = await tokenKeys.GetSigningKeys(invite, cancellationToken, refresh: true);
            if (keys is null || !keys.TryGetValue(kid, out key))
            {
                return null;
            }
        }

        return [key];
    }
}
