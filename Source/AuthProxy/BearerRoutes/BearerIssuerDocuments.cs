// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Reads an issuer's metadata and signing keys under the configured origin and transport policy.
/// </summary>
/// <param name="httpClientFactory">The factory for the bounded, non-redirecting metadata client.</param>
/// <param name="logger">The logger.</param>
internal sealed class BearerIssuerDocuments(IHttpClientFactory httpClientFactory, ILogger<BearerIssuerMetadata> logger)
{
    /// <summary>
    /// Reads signing keys only after verifying the metadata's issuer and key address.
    /// </summary>
    /// <param name="issuer">The configured issuer.</param>
    /// <param name="cache">The issuer's cache, whose gate is held by the caller.</param>
    /// <param name="cancellationToken">Cancellation for both reads.</param>
    /// <returns>The signing keys, or no result when the documents do not satisfy the issuer policy.</returns>
    internal async Task<IReadOnlyCollection<SecurityKey>?> ReadSigningKeys(ResolvedBearerIssuer issuer, BearerIssuerMetadataCache cache, CancellationToken cancellationToken)
    {
        if (!TryGetMetadataAddress(issuer, out var metadataAddress))
        {
            return null;
        }

        using var client = httpClientFactory.CreateClient(BearerRouteDefaults.MetadataHttpClientName);
        using var metadata = JsonDocument.Parse(
            await ReadDocument(client, metadataAddress, cancellationToken),
            new JsonDocumentOptions { AllowDuplicateProperties = false });
        if (!NamesIssuer(metadata.RootElement, issuer.Issuer))
        {
            logger.IssuerMetadataNamesAnotherIssuer(issuer.Issuer, issuer.MetadataAddress);
            return null;
        }

        if (!TryGetKeyAddress(metadata.RootElement, issuer, out var keyAddress)
            || !PermitsKeyOrigin(metadataAddress, keyAddress, issuer, cache))
        {
            logger.IssuerKeyAddressRefused(issuer.Issuer, issuer.MetadataAddress);
            return null;
        }

        var json = await ReadDocument(client, keyAddress, cancellationToken);
        var keys = BearerSigningKeyImport.Import(
            json,
            issuer.RequireStrongKeys,
            !issuer.RequireStrongKeys && logger.IsEnabled(LogLevel.Warning) ? (keyId, reason) => WarnAboutSigningKey(issuer, cache, keyId, reason) : null);
        if (keys.Count == 0)
        {
            logger.IssuerKeySetEmpty(issuer.Issuer, issuer.MetadataAddress);
            return null;
        }

        return [.. keys];
    }

    static async Task<string> ReadDocument(HttpClient client, Uri address, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync(address, HttpCompletionOption.ResponseContentRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(cancellationToken);
    }

    static bool NamesIssuer(JsonElement root, string expectedIssuer) =>
        root.ValueKind == JsonValueKind.Object
        && root.TryGetProperty("issuer", out var issuer)
        && issuer.ValueKind == JsonValueKind.String
        && issuer.ValueEquals(expectedIssuer);

    static bool TryGetMetadataAddress(ResolvedBearerIssuer issuer, out Uri address) =>
        BearerRouteTable.TryParseAuthorityUri(issuer.MetadataAddress, out address, out var isLoopbackHttp)
        && !(issuer.RequireHttps && isLoopbackHttp);

    static bool TryGetKeyAddress(JsonElement root, ResolvedBearerIssuer issuer, out Uri keyAddress)
    {
        keyAddress = default!;
        var value = ReadString(root, "jwks_uri");
        if (!Uri.TryCreate(value, UriKind.Absolute, out var address))
        {
            return false;
        }

        keyAddress = address;
        return IsRequestAddress(address) && IsPermittedTransport(address, issuer);
    }

    static bool IsPermittedTransport(Uri address, ResolvedBearerIssuer issuer) =>
        string.Equals(address.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
        || (!issuer.RequireHttps && string.Equals(address.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal));

    static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    static bool IsRequestAddress(Uri address) => address.UserInfo.Length == 0 && address.Fragment.Length == 0;

    void WarnAboutSigningKey(ResolvedBearerIssuer issuer, BearerIssuerMetadataCache cache, string? keyId, string reason)
    {
        var displayId = keyId is null ? null : new string(keyId.Take(128).Select(_ => char.IsControl(_) ? '?' : _).ToArray());
        if (cache.ShouldWarnAboutSigningKey(displayId))
        {
            logger.SigningKeyAllowedWithoutStrongPolicy(issuer.Issuer, displayId, reason);
        }
    }

    bool PermitsKeyOrigin(Uri metadataAddress, Uri keyAddress, ResolvedBearerIssuer issuer, BearerIssuerMetadataCache cache)
    {
        var origin = BearerRouteTable.OriginOf(keyAddress);
        if (string.Equals(origin, BearerRouteTable.OriginOf(metadataAddress), StringComparison.Ordinal)
            || string.Equals(origin, issuer.TrustedKeyOrigin, StringComparison.Ordinal))
        {
            return true;
        }

        if (issuer.RestrictKeyOrigin)
        {
            return false;
        }

        if (logger.IsEnabled(LogLevel.Warning) && cache.ShouldWarnAboutKeyOrigin(origin))
        {
            if (keyAddress.Scheme == Uri.UriSchemeHttp && !keyAddress.IsLoopback)
            {
                logger.NonLoopbackHttpSigningKeysAllowed(issuer.Issuer, origin);
            }
            else
            {
                logger.IssuerKeyOriginAllowedWithoutRestriction(issuer.Issuer, origin);
            }
        }

        return true;
    }
}
