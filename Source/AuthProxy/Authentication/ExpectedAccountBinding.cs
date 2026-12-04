// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Binds the account a sign-in hand-off expects to the provider authentication round-trip, and compares it with the
/// canonical identity the provider actually returned.
/// </summary>
/// <remarks>
/// The binding travels inside the protected challenge properties, so a value read back at the callback was put there by
/// AuthProxy when it started this handshake. It never grants anything — it only decides whether this exact callback may
/// become a session.
/// </remarks>
public static class ExpectedAccountBinding
{
    /// <summary>The query key the signed hand-off envelope is presented under.</summary>
    public const string QueryKey = "expected_account";

    /// <summary>The protected-properties key holding the expected provider key.</summary>
    public const string ProviderStateKey = "Cratis.AuthProxy.ExpectedAccountProvider";

    /// <summary>The protected-properties key holding the expected provider subject.</summary>
    public const string SubjectStateKey = "Cratis.AuthProxy.ExpectedAccountSubject";

    /// <summary>The protected-properties key holding the hint the envelope disclosed, for the explanatory page.</summary>
    public const string HintStateKey = "Cratis.AuthProxy.ExpectedAccountHint";

    /// <summary>
    /// Binds the expected account of a presented envelope, or re-binds the one a refused hand-off re-armed.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="authentication">The authentication configuration naming the providers.</param>
    /// <param name="scheme">The provider scheme the challenge is for.</param>
    /// <param name="properties">The provider challenge properties.</param>
    /// <returns>
    /// <see langword="true"/> when nothing was presented or a presented envelope was honoured; <see langword="false"/>
    /// when an envelope was presented and the guarantee cannot be made.
    /// </returns>
    /// <remarks>
    /// A presented envelope that cannot be verified, that names another provider, or that names a provider with no
    /// canonical identity configured is refused outright. Skipping it silently is the reported defect: the sign-in would
    /// complete as whichever account the provider defaults to and the hand-off would never know.
    /// </remarks>
    public static async Task<bool> TryBind(HttpContext context, C.Authentication authentication, string scheme, AuthenticationProperties properties)
    {
        if (context.Request.Query.TryGetValue(QueryKey, out var presented) && presented.Count > 0)
        {
            var validator = context.RequestServices.GetService<IExpectedAccountEnvelopeValidator>();
            if (validator is null)
            {
                return false;
            }

            var verified = await validator.Validate(presented.ToString(), context.RequestAborted);
            if (verified is null || !NamesProvider(authentication, scheme, verified.ProviderKey))
            {
                return false;
            }

            Bind(properties, verified);
            return true;
        }

        if (context.Request.Cookies.TryGetValue(Cookies.ExpectedAccount, out var protectedState)
            && context.RequestServices.GetService<IExpectedAccountProtector>() is { } protector
            && protector.TryUnprotect(protectedState, out var state)
            && NamesProvider(authentication, scheme, state.ProviderKey))
        {
            Bind(properties, new ExpectedAccount(state.ProviderKey, state.Subject, state.Hint));
        }

        return true;
    }

    /// <summary>
    /// Reads the bound expected account from protected state.
    /// </summary>
    /// <param name="properties">The protected properties returned with the callback.</param>
    /// <param name="expected">The bound account when one is present; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when a complete binding is present; otherwise <see langword="false"/>.</returns>
    public static bool TryRead(AuthenticationProperties? properties, out ExpectedAccount? expected)
    {
        expected = null;
        if (properties is null
            || !properties.Items.TryGetValue(ProviderStateKey, out var provider)
            || string.IsNullOrEmpty(provider)
            || !properties.Items.TryGetValue(SubjectStateKey, out var subject)
            || string.IsNullOrEmpty(subject))
        {
            return false;
        }

        properties.Items.TryGetValue(HintStateKey, out var hint);
        expected = new ExpectedAccount(provider, subject, hint ?? string.Empty);
        return true;
    }

    /// <summary>
    /// Determines whether the identity the provider returned is the account the hand-off expected.
    /// </summary>
    /// <param name="expected">The bound expected account.</param>
    /// <param name="identity">The canonical identity the callback resolved, when one did.</param>
    /// <returns><see langword="true"/> when both the provider key and the subject match exactly.</returns>
    /// <remarks>
    /// Fails closed: without a resolved canonical identity there is no subject to compare, and a sign-in that cannot be
    /// shown to be the expected account is not it.
    /// </remarks>
    public static bool Matches(ExpectedAccount expected, CanonicalFederatedIdentity? identity) =>
        identity is not null
        && FixedTimeEquals(expected.ProviderKey, identity.ProviderKey)
        && FixedTimeEquals(expected.Subject, identity.Subject);

    /// <summary>
    /// Removes the binding from protected state once it has been honoured.
    /// </summary>
    /// <param name="properties">The protected properties.</param>
    public static void Clear(AuthenticationProperties? properties)
    {
        properties?.Items.Remove(ProviderStateKey);
        properties?.Items.Remove(SubjectStateKey);
        properties?.Items.Remove(HintStateKey);
    }

    /// <summary>
    /// Gets a stable, non-reversing fingerprint of a subject, for a log line that must not carry one in clear.
    /// </summary>
    /// <param name="subject">The provider subject.</param>
    /// <returns>The first bytes of the subject's SHA-256 digest, hex-encoded.</returns>
    internal static string Fingerprint(string subject) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(subject)))[..12];

    static void Bind(AuthenticationProperties properties, ExpectedAccount expected)
    {
        properties.Items[ProviderStateKey] = expected.ProviderKey;
        properties.Items[SubjectStateKey] = expected.Subject;
        if (expected.Hint.Length > 0)
        {
            properties.Items[HintStateKey] = expected.Hint;
            LoginHintChallenge.Apply(properties, expected.Hint);
        }
    }

    static bool NamesProvider(C.Authentication authentication, string scheme, string providerKey)
    {
        var keys = authentication.OidcProviders
            .Where(_ => OidcProviderScheme.FromName(_.Name) == scheme)
            .Select(_ => _.CanonicalIdentity?.ProviderKey)
            .Concat(authentication.OAuthProviders
                .Where(_ => OidcProviderScheme.FromName(_.Name) == scheme)
                .Select(_ => _.CanonicalIdentity?.ProviderKey))
            .ToArray();

        return keys.Length == 1 && !string.IsNullOrEmpty(keys[0]) && string.Equals(keys[0], providerKey, StringComparison.Ordinal);
    }

    static bool FixedTimeEquals(string expected, string? actual) =>
        actual is not null
        && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(actual));
}
