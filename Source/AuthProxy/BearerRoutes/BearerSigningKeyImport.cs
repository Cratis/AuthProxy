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
    /// <returns>The imported keys; empty when none is usable.</returns>
    internal static IReadOnlyCollection<SecurityKey> Import(string json)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            return [];
        }

        if (!document.RootElement.TryGetProperty("keys", out var entries) || entries.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var keys = new List<SecurityKey>();
        foreach (var entry in entries.EnumerateArray())
        {
            if (TryImport(entry) is { } key)
            {
                keys.Add(key);
            }
        }

        return keys;
    }

    static bool IsSigningKey(JsonWebKey jwk) => string.IsNullOrEmpty(jwk.Use) || jwk.Use == JsonWebKeyUseNames.Sig;

    static SecurityKey? TryImport(JsonElement entry)
    {
        if (entry.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        try
        {
            var jwk = JsonWebKey.Create(entry.GetRawText());
            if (!IsSigningKey(jwk))
            {
                return null;
            }

            return (jwk.Kty, jwk.Alg) switch
            {
                (JsonWebAlgorithmsKeyTypes.RSA, null or "" or SecurityAlgorithms.RsaSha256) => ImportRsa(jwk),
                (JsonWebAlgorithmsKeyTypes.EllipticCurve, null or "" or SecurityAlgorithms.EcdsaSha256) => ImportEc(jwk),
                _ => null,
            };
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException or ArgumentException or JsonException)
        {
            return null;
        }
    }

    static SecurityKey? ImportRsa(JsonWebKey jwk)
    {
        var modulus = Base64UrlEncoder.DecodeBytes(jwk.N);
        var exponent = Base64UrlEncoder.DecodeBytes(jwk.E);
        if (modulus.Length > MaximumModulusBytes || exponent.Length > MaximumExponentBytes)
        {
            return null;
        }

        modulus = TrimLeadingZeros(modulus);
        if (BitLength(modulus) < MinimumRsaBits)
        {
            return null;
        }

        var parameters = new RSAParameters { Modulus = modulus, Exponent = TrimLeadingZeros(exponent) };
        using var rsa = RSA.Create();
        rsa.ImportParameters(parameters);
        if (rsa.KeySize < MinimumRsaBits)
        {
            return null;
        }

        return jwk.X5c.Count == 0 ? new RsaSecurityKey(parameters) { KeyId = jwk.Kid } : ImportCertificate(jwk, rsa);
    }

    static ECDsaSecurityKey? ImportEc(JsonWebKey jwk)
    {
        if (jwk.Crv != JsonWebKeyECTypes.P256)
        {
            return null;
        }

        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(jwk.X), Y = Base64UrlEncoder.DecodeBytes(jwk.Y) },
        };
        ECDsa? ecdsa = null;
        try
        {
            ecdsa = ECDsa.Create(parameters);
            if (ecdsa.KeySize != 256 || !MatchesCertificate(jwk, ecdsa))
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
