// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Refuses to start with an expected-account check whose trust is ambiguous, absent or unbounded.
/// </summary>
/// <remarks>
/// The check is what stands between a hand-off and a session for the wrong account, so a deployment that configures it
/// half-way must not start and quietly accept every account instead.
/// </remarks>
public sealed class ExpectedAccountConfigurationValidator : IValidateOptions<C.AuthProxy>
{
    /// <summary>The shortest accepted <see cref="C.ExpectedAccount.MaxLifetime"/>.</summary>
    public static readonly TimeSpan MinimumLifetime = TimeSpan.FromSeconds(30);

    /// <summary>The longest accepted <see cref="C.ExpectedAccount.MaxLifetime"/>.</summary>
    public static readonly TimeSpan MaximumLifetime = TimeSpan.FromMinutes(15);

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, C.AuthProxy options)
    {
        var expected = options.SignIn?.ExpectedAccount;
        if (expected is null)
        {
            return ValidateOptionsResult.Success;
        }

        var failures = Problems(expected, options.Invite)
            .Select(problem => $"Cratis:AuthProxy:SignIn:ExpectedAccount: {problem}")
            .ToArray();

        return failures.Length == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    static IEnumerable<string> Problems(C.ExpectedAccount expected, C.Invite? invite)
    {
        var pinned = !string.IsNullOrWhiteSpace(expected.PublicKeyPem);
        if (expected.TrustInvitationIssuer == pinned)
        {
            yield return pinned
                ? "configure exactly one trust source: TrustInvitationIssuer or PublicKeyPem, not both."
                : "configure exactly one trust source: TrustInvitationIssuer or PublicKeyPem.";
        }

        if (expected.TrustInvitationIssuer && !HasInvitationTrust(invite))
        {
            yield return "TrustInvitationIssuer requires Cratis:AuthProxy:Invite to configure PublicKeyPem or TokenMetadataUrl.";
        }

        var issuer = expected.Issuer is { Length: > 0 } ? expected.Issuer : expected.TrustInvitationIssuer ? invite?.Issuer ?? string.Empty : string.Empty;
        var audience = expected.Audience is { Length: > 0 } ? expected.Audience : expected.TrustInvitationIssuer ? invite?.Audience ?? string.Empty : string.Empty;
        if (string.IsNullOrWhiteSpace(issuer))
        {
            yield return "Issuer is required; with TrustInvitationIssuer it may be inherited from Cratis:AuthProxy:Invite:Issuer.";
        }

        if (string.IsNullOrWhiteSpace(audience))
        {
            yield return "Audience is required; with TrustInvitationIssuer it may be inherited from Cratis:AuthProxy:Invite:Audience.";
        }

        if (expected.MaxLifetime < MinimumLifetime || expected.MaxLifetime > MaximumLifetime)
        {
            yield return $"MaxLifetime must be between {MinimumLifetime} and {MaximumLifetime}.";
        }
    }

    static bool HasInvitationTrust(C.Invite? invite) =>
        invite is not null && (!string.IsNullOrWhiteSpace(invite.PublicKeyPem) || !string.IsNullOrWhiteSpace(invite.TokenMetadataUrl));
}
