// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Cratis.AuthProxy.ForwardedIdentity;

/// <summary>Formats the Arc v1 signature envelope.</summary>
internal static class ForwardedIdentityEnvelope
{
    /// <summary>The sole Arc v1 proof header.</summary>
    internal const string Header = Headers.ForwardedIdentitySignature;

    /// <summary>Creates a fresh 256-bit base64url nonce.</summary>
    /// <returns>The nonce text.</returns>
    internal static string NewNonce() => Base64Url(RandomNumberGenerator.GetBytes(32));

    /// <summary>Computes the HMAC-SHA256 proof.</summary>
    /// <param name="secret">The shared key.</param>
    /// <param name="canonical">The framed canonical bytes.</param>
    /// <returns>The unpadded base64url MAC.</returns>
    internal static string Mac(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> canonical) => Base64Url(HMACSHA256.HashData(secret, canonical));

    /// <summary>Formats the five-part v1 envelope.</summary>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="timestamp">The Unix-seconds timestamp.</param>
    /// <param name="nonce">The nonce.</param>
    /// <param name="mac">The MAC.</param>
    /// <returns>The signature header value.</returns>
    internal static string Format(string keyId, string timestamp, string nonce, string mac) =>
        Format(ForwardedIdentityCanonicalInput.Version1, keyId, timestamp, nonce, mac);

    /// <summary>Formats the five-part envelope of the version the canonical input was built for.</summary>
    /// <param name="version">The proof version, <c language="text">v1</c> or <c language="text">v3</c>.</param>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="timestamp">The Unix-seconds timestamp.</param>
    /// <param name="nonce">The nonce.</param>
    /// <param name="mac">The MAC.</param>
    /// <returns>The signature header value.</returns>
    internal static string Format(string version, string keyId, string timestamp, string nonce, string mac) => $"{version}.{keyId}.{timestamp}.{nonce}.{mac}";

    /// <summary>Checks that the v3 proof covers the final request under the configured signing key.</summary>
    /// <param name="request">The final outbound request.</param>
    /// <param name="key">The validated signing key from the bearer route snapshot.</param>
    /// <param name="proof">The outgoing signature header value.</param>
    /// <returns>Whether the proof covers the outgoing rehearsal and identity.</returns>
    internal static bool CoversRehearsal(HttpRequestMessage request, ForwardedIdentitySigningKey key, string proof)
    {
        if (proof.Length > 177 || !TryReadV3(proof, key.KeyId, out var parts))
        {
            return false;
        }

        if (!ForwardedIdentityCanonicalInput.TryCreate(request, key.Audience, key.KeyId, parts[2], parts[3], out var canonical, out var version, out _)
            || version != ForwardedIdentityCanonicalInput.Version3)
        {
            return false;
        }

        var expected = Mac(key.Secret.Span, canonical);
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(parts[4]));
    }

    /// <summary>Encodes bytes as unpadded base64url.</summary>
    /// <param name="bytes">The input bytes.</param>
    /// <returns>The encoded bytes.</returns>
    internal static string Base64Url(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static bool TryReadV3(string proof, string keyId, out string[] parts)
    {
        parts = proof.Split('.');
        return parts.Length == 5 && parts[0] == ForwardedIdentityCanonicalInput.Version3 && parts[1] == keyId
            && long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out _)
            && IsEncoded256BitValue(parts[3]) && IsEncoded256BitValue(parts[4]);
    }

    static bool IsEncoded256BitValue(string value) =>
        value.Length == 43 && System.Buffers.Text.Base64Url.IsValid(value);
}
