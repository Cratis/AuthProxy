// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Cratis.AuthProxy.ForwardedIdentity.for_V2;

/// <summary>
/// Independent, browser-only test receiver from the Arc v2 spec: no production canonicalizer, context
/// projector, envelope parser, principal parser or private key is used below this boundary.
/// </summary>
/// <param name="audience">The receiver's expected audience.</param>
/// <param name="tenantHeader">The receiver's configured tenant header.</param>
/// <param name="publicKeys">The receiver's verification keys by key identifier.</param>
/// <param name="now">The receiver's fixed clock, when specified.</param>
internal sealed partial class BrowserProofVerifier(string audience, string tenantHeader, IReadOnlyDictionary<string, byte[]> publicKeys, DateTimeOffset? now = null)
{
    static readonly string[] _context = ["x-cratis-credential-kind", "x-cratis-credential-id", "x-cratis-issuer", "x-cratis-subject", "x-cratis-idp", "x-cratis-auth-time", "x-cratis-acr", "x-cratis-amr", "x-cratis-act", "x-cratis-grant-id", "x-cratis-policy-epoch", "x-cratis-sender-binding", "x-cratis-bearer-sha256"];
    static readonly string[] _routing = ["x-cratis-token-client-id", "x-cratis-token-scope", "x-cratis-tenant-id", "tenant-id", "x-cratis-microservice", "service-id"];
    static readonly string[] _unsupported = ["x-cratis-act", "x-cratis-grant-id", "x-cratis-bearer-sha256"];
    readonly HashSet<string> _nonces = new(StringComparer.Ordinal);

    [GeneratedRegex("^(?:0|[1-9][0-9]{0,18})$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex TimestampFormat { get; }

    [GeneratedRegex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex AccountFormat { get; }

    [GeneratedRegex("%[0-9a-fA-F]{2}", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex PercentFormat { get; }

    static bool IsBrowser(SortedDictionary<string, string> snapshot)
    {
        if (snapshot["x-cratis-credential-kind"] != "browser-session" || snapshot["x-cratis-sender-binding"] != "none") return false;
        if (!Guid.TryParseExact(snapshot["x-cratis-credential-id"], "D", out var credential) || credential == Guid.Empty) return false;
        return !snapshot.Keys.Any(IsUnsupported);
    }

    static bool IsUnsupported(string name) => name.StartsWith("x-cratis-on-behalf", StringComparison.Ordinal)
        || _unsupported.Contains(name);

    static bool IsPerson(SortedDictionary<string, string> snapshot)
    {
        if (snapshot["x-cratis-issuer"] != BrowserSessionFixture.Realm || snapshot["x-cratis-idp"] != "https://upstream.example/") return false;
        if (snapshot["x-cratis-auth-time"] != "1700000000" || snapshot["x-cratis-acr"] != "basic") return false;
        return AccountFormat.IsMatch(snapshot["x-cratis-subject"]);
    }

    static bool IsPrincipal(SortedDictionary<string, string> snapshot)
    {
        using var principal = JsonDocument.Parse(Convert.FromBase64String(snapshot["x-ms-client-principal"]));
        if (principal.RootElement.GetProperty("userId").GetString() != snapshot["x-cratis-subject"]) return false;
        return snapshot["x-ms-client-principal-id"] == snapshot["x-cratis-subject"] && snapshot["x-ms-client-principal-name"].Length != 0;
    }

    static void Add(SortedDictionary<string, string> snapshot, string name, IEnumerable<string> values)
    {
        var entries = values.ToArray();
        if (entries.Length != 1 || !snapshot.TryAdd(name, entries[0].Trim(' ', '\t'))) throw new FormatException();
        if (snapshot.Count > 64) throw new FormatException();
        if (snapshot[name].Any(character => character < 32 || character > 126)) throw new FormatException();
    }

    static void Frame(StringBuilder builder, string value) => builder.Append(Encoding.UTF8.GetByteCount(value).ToString(CultureInfo.InvariantCulture)).Append(':').Append(value).Append('\n');

    static byte[] Decode(string text)
    {
        if (text.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not '-' and not '_')) throw new FormatException();
        var bytes = Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (text.Length % 4)) % 4));
        if (Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') != text) throw new FormatException();
        return bytes;
    }

    internal bool Accept(HttpRequestMessage request)
    {
        try
        {
            var parts = Envelope(request);
            if (parts is null || !publicKeys.TryGetValue(parts[1], out var publicKey)) return false;
            var snapshot = Snapshot(request);
            if (!IsBrowser(snapshot)) return false;
            if (!IsPerson(snapshot)) return false;
            if (!IsPrincipal(snapshot)) return false;
            var input = Canonical(request, parts, snapshot);
            if (input.Length > 32768) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(publicKey, out _);
            return verifier.VerifyData(input, Decode(parts[4]), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) && _nonces.Add(parts[3]);
        }
        catch (Exception error) when (error is ArgumentException or FormatException or InvalidOperationException or KeyNotFoundException or JsonException or CryptographicException or OverflowException)
        {
            return false;
        }
    }

    string[]? Envelope(HttpRequestMessage request)
    {
        var envelope = request.Headers.GetValues("x-cratis-forwarded-identity-signature").Single();
        var parts = envelope.Split('.');
        if (envelope.Length > 256 || parts.Length != 5) return null;
        if (parts[0] != "v2") return null;
        if (!IsFresh(parts[2])) return null;
        if (Decode(parts[3]).Length != 16) return null;
        return Decode(parts[4]).Length == 64 ? parts : null;
    }

    bool IsFresh(string text)
    {
        if (!TimestampFormat.IsMatch(text)) return false;
        var timestamp = long.Parse(text, CultureInfo.InvariantCulture);
        var currentTime = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        return timestamp >= currentTime - 60 && timestamp <= currentTime + 30;
    }

    SortedDictionary<string, string> Snapshot(HttpRequestMessage request)
    {
        var snapshot = new SortedDictionary<string, string>(StringComparer.Ordinal);
        var headers = request.Headers.NonValidated.Select(header => KeyValuePair.Create(header.Key, header.Value.AsEnumerable()));
        if (request.Content is not null) headers = headers.Concat(request.Content.Headers.NonValidated.Select(header => KeyValuePair.Create(header.Key, header.Value.AsEnumerable())));
        foreach (var header in headers)
        {
            var name = header.Key.ToLowerInvariant();
            if (IsCovered(name)) Add(snapshot, name, header.Value);
        }
        return snapshot;
    }

    bool IsCovered(string name) => name.StartsWith("x-ms-client-principal", StringComparison.Ordinal)
        || name.StartsWith("x-cratis-on-behalf", StringComparison.Ordinal) || _context.Contains(name)
        || _routing.Contains(name) || name.Equals(tenantHeader, StringComparison.OrdinalIgnoreCase);

    byte[] Canonical(HttpRequestMessage request, string[] parts, SortedDictionary<string, string> snapshot)
    {
        var path = PercentFormat.Replace(request.RequestUri!.AbsolutePath, match => match.Value.ToUpperInvariant());
        var canonical = new StringBuilder("Cratis.AuthProxy.ForwardedIdentity.v2\n");
        foreach (var value in new[] { audience, parts[1], parts[2], parts[3], request.Method.Method, path, snapshot.Count.ToString(CultureInfo.InvariantCulture) }) Frame(canonical, value);
        foreach (var header in snapshot)
        {
            Frame(canonical, header.Key);
            Frame(canonical, header.Value);
        }
        return Encoding.UTF8.GetBytes(canonical.ToString());
    }
}
