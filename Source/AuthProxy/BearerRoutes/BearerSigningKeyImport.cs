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

    /// <summary>
    /// Imports the usable signing keys of a key set, skipping each entry that cannot be imported.
    /// </summary>
    /// <param name="keySet">The published key set.</param>
    /// <returns>The imported keys; empty when none is usable.</returns>
    internal static IReadOnlyCollection<SecurityKey> Import(JsonWebKeySet keySet)
    {
        var keys = new List<SecurityKey>();
        foreach (var jwk in keySet.Keys.Where(IsSigningKey))
        {
            if (TryImport(jwk) is { } key)
            {
                keys.Add(key);
            }
        }

        return keys;
    }

    static bool IsSigningKey(JsonWebKey jwk) => string.IsNullOrEmpty(jwk.Use) || jwk.Use == JsonWebKeyUseNames.Sig;

    static SecurityKey? TryImport(JsonWebKey jwk)
    {
        try
        {
            return (jwk.Kty, jwk.Alg) switch
            {
                (JsonWebAlgorithmsKeyTypes.RSA, null or "" or SecurityAlgorithms.RsaSha256) => ImportRsa(jwk),
                (JsonWebAlgorithmsKeyTypes.EllipticCurve, null or "" or SecurityAlgorithms.EcdsaSha256) => ImportEc(jwk),
                _ => null,
            };
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    static RsaSecurityKey? ImportRsa(JsonWebKey jwk)
    {
        var modulus = TrimLeadingZeros(Base64UrlEncoder.DecodeBytes(jwk.N));
        var exponent = TrimLeadingZeros(Base64UrlEncoder.DecodeBytes(jwk.E));
        if (BitLength(modulus) < MinimumRsaBits)
        {
            return null;
        }

        var parameters = new RSAParameters { Modulus = modulus, Exponent = exponent };
        using var rsa = RSA.Create();
        rsa.ImportParameters(parameters);
        if (rsa.KeySize < MinimumRsaBits || !MatchesCertificate(jwk, rsa))
        {
            return null;
        }

        return new RsaSecurityKey(parameters) { KeyId = jwk.Kid };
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

    static bool MatchesCertificate(JsonWebKey jwk, AsymmetricAlgorithm key)
    {
        if (jwk.X5c.Count == 0)
        {
            return true;
        }

        using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(jwk.X5c[0]));
        return certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo());
    }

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
