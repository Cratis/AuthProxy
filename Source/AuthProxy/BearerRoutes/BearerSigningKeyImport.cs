// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Imports published keys one at a time, keeping only those usable for an allowed algorithm.
/// </summary>
internal static class BearerSigningKeyImport
{
    const int MinimumRsaBits = 2048;
    const int MaximumModulusBytes = 1024;
    const int MaximumExponentBytes = 8;

    /// <summary>
    /// Imports the usable signing keys of a key set, skipping each entry that cannot be imported.
    /// </summary>
    /// <param name="json">The published key set as JSON.</param>
    /// <param name="requireStrongKeys">Whether to refuse keys outside the stricter policy.</param>
    /// <param name="warn">Reports compatible keys that the stricter policy would refuse.</param>
    /// <returns>The imported keys; empty when none is usable.</returns>
    internal static IReadOnlyCollection<SecurityKey> Import(string json, bool requireStrongKeys, Action<string?, string>? warn)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            return [];
        }

        var keys = new List<SecurityKey>();
        foreach (var property in document.RootElement.EnumerateObject())
        {
            if (string.Equals(property.Name, "keys", StringComparison.OrdinalIgnoreCase) && property.Value.ValueKind == JsonValueKind.Array)
            {
                ImportEntries(keys, property.Value, requireStrongKeys, warn);
            }
        }

        return keys;
    }

    static void ImportEntries(List<SecurityKey> keys, JsonElement entries, bool requireStrongKeys, Action<string?, string>? warn)
    {
        foreach (var entry in entries.EnumerateArray())
        {
            if (TryRead(entry) is not { } jwk)
            {
                continue;
            }

            if (!requireStrongKeys)
            {
                AddCompatibleKeys(keys, jwk, warn);
            }
            else if (TryImportStrong(jwk, out _) is { } key)
            {
                keys.Add(key);
            }
        }
    }

    static JsonWebKey? TryRead(JsonElement entry)
    {
        try
        {
            return entry.ValueKind == JsonValueKind.Object ? JsonWebKey.Create(entry.GetRawText()) : null;
        }
        catch (Exception exception) when (IsInvalidKey(exception))
        {
            return null;
        }
    }

    static void AddCompatibleKeys(List<SecurityKey> keys, JsonWebKey jwk, Action<string?, string>? warn)
    {
        var count = keys.Count;
        var keySet = new JsonWebKeySet();
        keySet.Keys.Add(jwk);
        keys.AddRange(keySet.GetSigningKeys().Where(CanVerify));
        if (warn is not null && keys.Count != count)
        {
            WarnIfRejected(jwk, warn);
        }
    }

    static void WarnIfRejected(JsonWebKey jwk, Action<string?, string> warn)
    {
        switch (TryImportStrong(jwk, out var reason))
        {
            case null:
                warn(jwk.Kid, reason);
                break;
            case ECDsaSecurityKey ec:
                ec.ECDsa.Dispose();
                break;
            case X509SecurityKey x509:
                x509.Certificate.Dispose();
                break;
        }
    }

    static bool CanVerify(SecurityKey key)
    {
        try
        {
            if (key is RsaSecurityKey rsa)
            {
                // IdentityModel's JWK conversion can return parameters that the signature provider cannot import.
                using var imported = RSA.Create(rsa.Parameters);
            }

            return BearerRouteDefaults.AllowedAlgorithms.Any(algorithm => key.CryptoProviderFactory.IsSupportedAlgorithm(algorithm, key)
                && key.KeySize >= AsymmetricSignatureProvider.DefaultMinimumAsymmetricKeySizeInBitsForVerifyingMap[algorithm]);
        }
        catch (Exception exception) when (IsInvalidKey(exception))
        {
            return false;
        }
    }

    static bool IsInvalidKey(Exception exception) => exception is CryptographicException or FormatException or ArgumentException or JsonException;

    static SecurityKey? TryImportStrong(JsonWebKey jwk, out string reason)
    {
        reason = "unsupported key type or declared algorithm";
        if (!string.IsNullOrEmpty(jwk.Use) && jwk.Use != JsonWebKeyUseNames.Sig)
        {
            return null;
        }

        try
        {
            return (jwk.Kty, jwk.Alg) switch
            {
                (JsonWebAlgorithmsKeyTypes.RSA, null or "" or SecurityAlgorithms.RsaSha256) => ImportRsa(jwk, out reason),
                (JsonWebAlgorithmsKeyTypes.EllipticCurve, null or "" or SecurityAlgorithms.EcdsaSha256) => ImportEc(jwk, out reason),
                _ => null,
            };
        }
        catch (Exception exception) when (IsInvalidKey(exception))
        {
            return null;
        }
    }

    static SecurityKey? ImportRsa(JsonWebKey jwk, out string reason)
    {
        reason = "invalid RSA public parameters";
        var modulus = Base64UrlEncoder.DecodeBytes(jwk.N);
        var exponent = Base64UrlEncoder.DecodeBytes(jwk.E);
        if (modulus.Length > MaximumModulusBytes || exponent.Length > MaximumExponentBytes)
        {
            reason = "RSA parameters exceed the size limits";
            return null;
        }

        modulus = TrimLeadingZeros(modulus);
        if (BitLength(modulus) < MinimumRsaBits)
        {
            reason = "RSA modulus is smaller than 2048 bits";
            return null;
        }

        var parameters = new RSAParameters { Modulus = modulus, Exponent = TrimLeadingZeros(exponent) };
        using var rsa = RSA.Create();
        rsa.ImportParameters(parameters);
        if (rsa.KeySize < MinimumRsaBits)
        {
            reason = "RSA modulus is smaller than 2048 bits";
            return null;
        }

        reason = "invalid or mismatched x5c certificate";
        return jwk.X5c.Count == 0 ? new RsaSecurityKey(parameters) { KeyId = jwk.Kid } : ImportCertificate(jwk, rsa);
    }

    static ECDsaSecurityKey? ImportEc(JsonWebKey jwk, out string reason)
    {
        reason = "EC curve is not P-256";
        if (jwk.Crv != JsonWebKeyECTypes.P256)
        {
            return null;
        }

        reason = "invalid EC public parameters";
        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(jwk.X), Y = Base64UrlEncoder.DecodeBytes(jwk.Y) },
        };
        ECDsa? ecdsa = null;
        try
        {
            ecdsa = ECDsa.Create(parameters);
            if (ecdsa.KeySize != 256)
            {
                return null;
            }

            reason = "invalid or mismatched x5c certificate";
            if (!MatchesCertificate(jwk, ecdsa))
            {
                return null;
            }

            var key = new ECDsaSecurityKey(ecdsa) { KeyId = jwk.Kid };
            ecdsa = null;
            return key;
        }
        finally
        {
            ecdsa?.Dispose();
        }
    }

    static X509SecurityKey? ImportCertificate(JsonWebKey jwk, RSA rsa)
    {
        var certificate = LoadCertificate(jwk);
        try
        {
            if (!MatchesPublicKey(certificate, rsa))
            {
                return null;
            }

            var key = new X509SecurityKey(certificate) { KeyId = jwk.Kid };
            certificate = null;
            return key;
        }
        finally
        {
            certificate?.Dispose();
        }
    }

    static bool MatchesCertificate(JsonWebKey jwk, AsymmetricAlgorithm key)
    {
        if (jwk.X5c.Count == 0)
        {
            return true;
        }

        using var certificate = LoadCertificate(jwk);
        return MatchesPublicKey(certificate, key);
    }

    static X509Certificate2 LoadCertificate(JsonWebKey jwk) =>
        X509CertificateLoader.LoadCertificate(Convert.FromBase64String(jwk.X5c[0]));

    static bool MatchesPublicKey(X509Certificate2 certificate, AsymmetricAlgorithm key) =>
        certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo());

    static byte[] TrimLeadingZeros(byte[] value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0)
        {
            start++;
        }

        return start == 0 ? value : value[start..];
    }

    static int BitLength(byte[] trimmed) =>
        trimmed.Length == 0 || trimmed[0] == 0 ? 0 : ((trimmed.Length - 1) * 8) + (8 - byte.LeadingZeroCount(trimmed[0]));
}
