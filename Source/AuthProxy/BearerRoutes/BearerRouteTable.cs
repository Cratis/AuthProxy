// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;
using Cratis.AuthProxy.BearerRoutes.PersonalAccessTokens;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Resolves the bearer routes declared in <see cref="C.Service.BearerRoutes"/>.
/// </summary>
/// <remarks>
/// The bearer gate and the configuration validator have to agree on which paths are bearer routes and which
/// issuers they accept, so both resolve through here. A route that cannot be resolved — an unusable prefix or
/// metadata URL, an issuer that is not an absolute HTTPS URI, a service without a backend — is left out, which
/// leaves its path on the browser-session model; <see cref="BearerRouteConfigurationValidator"/> refuses such a
/// configuration at startup.
/// </remarks>
public static class BearerRouteTable
{
    /// <summary>
    /// The path segment RFC 8414 inserts between an issuer's host and path to locate its metadata document.
    /// </summary>
    public const string AuthorizationServerMetadataPath = "/.well-known/oauth-authorization-server";

    /// <summary>
    /// The RFC 9728 well-known path a protected resource's metadata document lives under.
    /// </summary>
    public const string ProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource";

    static readonly ConditionalWeakTable<C.AuthProxy, Resolution> _resolved = [];

    /// <summary>
    /// Gets every resolvable bearer route in the configuration.
    /// </summary>
    /// <param name="config">The auth proxy configuration to read.</param>
    /// <returns>The resolved routes.</returns>
    public static IReadOnlyList<ResolvedBearerRoute> All(C.AuthProxy config) => Resolve(config).Routes;

    /// <summary>
    /// Gets the resolvable bearer routes a single service declares.
    /// </summary>
    /// <param name="serviceName">The name of the service.</param>
    /// <param name="service">The service configuration.</param>
    /// <returns>The resolved routes.</returns>
    public static IEnumerable<ResolvedBearerRoute> For(string serviceName, C.Service service)
    {
        if (service.Backend is null)
        {
            yield break;
        }

        foreach (var route in service.BearerRoutes)
        {
            if (TryResolve(serviceName, service.Backend.BaseUrl, route, out var resolved))
            {
                yield return resolved;
            }
        }
    }

    /// <summary>
    /// Finds the bearer route covering a request path.
    /// </summary>
    /// <param name="path">The request path.</param>
    /// <param name="config">The auth proxy configuration to read.</param>
    /// <param name="route">The matching route.</param>
    /// <returns><see langword="true"/> when the path is on a bearer route; otherwise <see langword="false"/>.</returns>
    public static bool TryMatch(PathString path, C.AuthProxy config, out ResolvedBearerRoute route)
    {
        var routes = Resolve(config).Routes;
        for (var i = 0; i < routes.Length; i++)
        {
            if (path.StartsWithSegments(routes[i].Prefix))
            {
                route = routes[i];
                return true;
            }
        }

        route = default!;
        return false;
    }

    /// <summary>
    /// Determines whether a request path means the same thing to AuthProxy and to any backend that reads it.
    /// </summary>
    /// <param name="path">The request path, as decoded by the server.</param>
    /// <returns><see langword="true"/> when the path carries nothing a backend could decode or normalize differently; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// The server decodes a path before the gate sees it, except for an encoded <c language="text">/</c>, and a double-encoded
    /// character arrives still encoded. Either leaves a <c language="text">%</c> in the path, as does anything else the
    /// backend might decode once more. A backslash is a separator to some servers, and a dot segment is removed by
    /// most. A semicolon starts a path parameter, which some servers strip before resolving dot segments — Tomcat,
    /// Jetty and Spring read <c language="text">/mcp/..;/api</c> as <c language="text">/api</c> — and others keep, the same
    /// rule <see cref="AnonymousPathPolicy"/> applies to a declared prefix. A backend that decoded
    /// <c language="text">/mcp/..%2Fapi</c> into <c language="text">/api</c> would receive a principal vouched for on a bearer route
    /// at a path that is not one. Repeated separators are also refused because a backend may collapse them and
    /// select a narrower route whose policy was not checked. A bearer route accepts none of these.
    /// </remarks>
    public static bool IsUnambiguous(PathString path)
    {
        var value = path.Value ?? string.Empty;
        if (ContainsAmbiguousCharacters(value))
        {
            return false;
        }

        foreach (var segment in value.Split('/'))
        {
            if (string.Equals(segment, ".", StringComparison.Ordinal) || string.Equals(segment, "..", StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Finds the bearer route whose protected-resource metadata document a request path names.
    /// </summary>
    /// <param name="path">The request path.</param>
    /// <param name="config">The auth proxy configuration to read.</param>
    /// <param name="route">The route declaring that metadata path.</param>
    /// <returns><see langword="true"/> when the path is exactly a declared metadata path; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// Matched exactly, not as a prefix: the metadata document is the one thing on a bearer route that is served
    /// without a token, so nothing under it is.
    /// </remarks>
    public static bool TryMatchResourceMetadata(PathString path, C.AuthProxy config, out ResolvedBearerRoute route)
    {
        var candidate = (path.Value ?? string.Empty).TrimEnd('/');
        var routes = Resolve(config).Routes;
        for (var i = 0; i < routes.Length; i++)
        {
            if (routes[i].ResourceMetadataPath is { } metadataPath
                && string.Equals(metadataPath, candidate, StringComparison.OrdinalIgnoreCase))
            {
                route = routes[i];
                return true;
            }
        }

        route = default!;
        return false;
    }

    /// <summary>
    /// Determines whether an issuer is accepted on any bearer route.
    /// </summary>
    /// <param name="issuer">The issuer identifier to look for.</param>
    /// <param name="config">The auth proxy configuration to read.</param>
    /// <returns><see langword="true"/> when some bearer route accepts the issuer; otherwise <see langword="false"/>.</returns>
    public static bool IsBearerRouteIssuer(string issuer, C.AuthProxy config) => Resolve(config).Issuers.Contains(issuer);

    /// <summary>
    /// Determines whether a path prefix is an MCP route: its first segment is <c language="text">mcp</c>, ignoring case.
    /// </summary>
    /// <param name="prefix">The path prefix, as configured or normalized.</param>
    /// <returns><see langword="true"/> when the prefix is <c language="text">/mcp</c> or lies under it; otherwise <see langword="false"/>.</returns>
    public static bool IsMcpPrefix(string? prefix) =>
        (prefix ?? string.Empty).Trim().Trim('/').Split('/')[0].Equals("mcp", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Resolves a configured issuer, applying its defaults.
    /// </summary>
    /// <param name="issuer">The configured issuer.</param>
    /// <param name="resolved">The resolved issuer.</param>
    /// <returns><see langword="true"/> when the issuer is usable; otherwise <see langword="false"/>.</returns>
    public static bool TryResolveIssuer(C.BearerIssuer issuer, out ResolvedBearerIssuer resolved)
    {
        resolved = default!;

        if (!TryParseAuthorityUri(issuer.Issuer, out var issuerUri, out var isLoopbackHttp))
        {
            return false;
        }

        var metadataAddress = ResolveMetadataAddress(issuer, issuerUri, isLoopbackHttp);
        if (metadataAddress is null)
        {
            return false;
        }

        if (!TryResolveTrustedKeyOrigin(issuer, isLoopbackHttp, out var trustedKeyOrigin))
        {
            return false;
        }

        var tokenTypes = issuer.TokenTypes.Where(_ => !string.IsNullOrWhiteSpace(_)).Select(_ => _.Trim()).ToArray();
        resolved = new ResolvedBearerIssuer(
            issuer.Issuer.Trim(),
            metadataAddress,
            tokenTypes.Length > 0 ? tokenTypes : C.BearerIssuer.DefaultTokenTypes,
            RequireHttps: !isLoopbackHttp)
        {
            RestrictKeyOrigin = issuer.RestrictKeyOrigin,
            RequireStrongKeys = issuer.RequireStrongKeys,
            TrustedKeyOrigin = trustedKeyOrigin,
            Introspection = issuer.Introspection,
        };

        return true;
    }

    /// <summary>
    /// Parses an absolute URI an authorization server or a resource is identified by.
    /// </summary>
    /// <param name="candidate">The configured value.</param>
    /// <param name="uri">The parsed URI.</param>
    /// <param name="isLoopbackHttp">Whether the URI is a plain-HTTP loopback development address.</param>
    /// <returns><see langword="true"/> when the value is usable; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// HTTPS is required, except on a loopback host, so neither a token's trust anchor nor the address a client is
    /// told to fetch metadata from can be downgraded outside a developer's own machine. Query, fragment and user
    /// information are refused because none of them belongs in an identifier.
    /// </remarks>
    public static bool TryParseAuthorityUri(string? candidate, out Uri uri, out bool isLoopbackHttp)
    {
        isLoopbackHttp = false;
        if (string.IsNullOrWhiteSpace(candidate)
            || !Uri.TryCreate(candidate.Trim(), UriKind.Absolute, out uri!))
        {
            uri = default!;
            return false;
        }

        if (HasAuthorityDecorations(uri))
        {
            uri = default!;
            return false;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
        {
            return true;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal) && uri.IsLoopback)
        {
            isLoopbackHttp = true;
            return true;
        }

        uri = default!;
        return false;
    }

    /// <summary>
    /// Gets the normalized origin of an address: its lower-case scheme, host and effective port.
    /// </summary>
    /// <param name="address">The address.</param>
    /// <returns>The origin.</returns>
    internal static string OriginOf(Uri address) => $"{address.Scheme}://{address.IdnHost.ToLowerInvariant()}:{address.Port}";

    static bool TryResolve(string serviceName, string backendBaseUrl, C.BearerRoute route, out ResolvedBearerRoute resolved)
    {
        resolved = default!;

        var tokens = route.PersonalAccessTokens;
        if (AnonymousPathPolicy.Evaluate(route.PathPrefix, out var prefix) != AnonymousPathRejection.None
            || !HasUsableTokenConfiguration(route, tokens))
        {
            return false;
        }

        var issuers = ResolveIssuers(route);
        if (issuers is null)
        {
            return false;
        }

        var metadata = ResolveResourceMetadata(route, prefix, issuers.Count > 0);
        if (metadata is null)
        {
            return false;
        }

        resolved = new ResolvedBearerRoute(serviceName, backendBaseUrl, prefix, issuers, route, metadata.Url, metadata.Path, ProfileOf(issuers.Count, tokens), tokens?.ResourceKey);
        return true;
    }

    static BearerProfile ProfileOf(int issuerCount, C.BearerRoutePersonalAccessTokens? tokens) =>
        (issuerCount, tokens) switch
        {
            (0, not null) => BearerProfile.PatOnly,
            (_, not null) => BearerProfile.Combined,
            _ => BearerProfile.OAuthOnly,
        };

    static bool ContainsAmbiguousCharacters(string value) =>
        value.Contains('%', StringComparison.Ordinal)
        || value.Contains('\\', StringComparison.Ordinal)
        || value.Contains(';', StringComparison.Ordinal)
        || value.Contains("//", StringComparison.Ordinal);

    static bool HasAuthorityDecorations(Uri uri) =>
        !string.IsNullOrEmpty(uri.Query)
        || !string.IsNullOrEmpty(uri.Fragment)
        || !string.IsNullOrEmpty(uri.UserInfo);

    static bool TryResolveTrustedKeyOrigin(C.BearerIssuer issuer, bool issuerIsLoopbackHttp, out string? origin)
    {
        origin = null;
        if (string.IsNullOrWhiteSpace(issuer.TrustedKeyOrigin))
        {
            return true;
        }

        if (!TryParseAuthorityUri(issuer.TrustedKeyOrigin, out var uri, out var originIsLoopbackHttp)
            || !IsOriginOnly(uri, originIsLoopbackHttp, issuerIsLoopbackHttp))
        {
            return false;
        }

        origin = OriginOf(uri);
        return true;
    }

    static bool IsOriginOnly(Uri uri, bool isLoopbackHttp, bool issuerIsLoopbackHttp) =>
        uri.AbsolutePath == "/" && (issuerIsLoopbackHttp || !isLoopbackHttp);

    static string? ResolveMetadataAddress(C.BearerIssuer issuer, Uri issuerUri, bool isLoopbackHttp)
    {
        if (string.IsNullOrWhiteSpace(issuer.MetadataAddress))
        {
            return $"{issuerUri.GetLeftPart(UriPartial.Authority)}{AuthorizationServerMetadataPath}{issuerUri.AbsolutePath.TrimEnd('/')}";
        }

        if (!TryParseAuthorityUri(issuer.MetadataAddress, out var metadataUri, out var metadataIsLoopbackHttp))
        {
            return null;
        }

        return metadataIsLoopbackHttp && !isLoopbackHttp ? null : metadataUri.AbsoluteUri;
    }

    static bool HasUsableTokenConfiguration(C.BearerRoute route, C.BearerRoutePersonalAccessTokens? tokens)
    {
        if (route.Issuers.Count == 0 && tokens is null)
        {
            return false;
        }

        if (route.Issuers.Count > 0 && route.Audiences.All(string.IsNullOrWhiteSpace))
        {
            return false;
        }

        return tokens is null || PersonalAccessTokenClassifier.IsValidResourceKey(tokens.ResourceKey);
    }

    static List<ResolvedBearerIssuer>? ResolveIssuers(C.BearerRoute route)
    {
        var issuers = new List<ResolvedBearerIssuer>();
        foreach (var issuer in route.Issuers)
        {
            if (!TryResolveIssuer(issuer, out var resolvedIssuer))
            {
                return null;
            }

            issuers.Add(resolvedIssuer);
        }

        return issuers;
    }

    static ResourceMetadata? ResolveResourceMetadata(C.BearerRoute route, string prefix, bool hasIssuers)
    {
        if (!hasIssuers)
        {
            // No OAuth metadata to serve: the well-known path of the resource is answered with a not-found by the
            // gate, so it is not proxied to the backend as an unauthenticated browser path.
            return string.IsNullOrWhiteSpace(route.ResourceMetadataUrl)
                ? new(null, ProtectedResourceMetadataPath + prefix)
                : null;
        }

        if (string.IsNullOrWhiteSpace(route.ResourceMetadataUrl))
        {
            return new(null, null);
        }

        if (!TryParseAuthorityUri(route.ResourceMetadataUrl, out var metadataUrl, out _)
            || AnonymousPathPolicy.Evaluate(metadataUrl.AbsolutePath, out var metadataPath) != AnonymousPathRejection.None)
        {
            return null;
        }

        return new(metadataUrl, metadataPath);
    }

    static Resolution Resolve(C.AuthProxy config) => _resolved.GetValue(config, Create);

    static Resolution Create(C.AuthProxy config)
    {
        // Longest prefix first, so a narrower route declared under a wider one is the one that applies to it.
        var routes = config.Services
            .SelectMany(_ => For(_.Key, _.Value))
            .Select(_ => _ with { OptionsSnapshot = config })
            .OrderByDescending(_ => _.Prefix.Length)
            .ToArray();
        var issuers = routes
            .SelectMany(_ => _.Issuers)
            .Select(_ => _.Issuer)
            .ToHashSet(StringComparer.Ordinal);

        return new Resolution(routes, issuers);
    }

    sealed record ResourceMetadata(Uri? Url, string? Path);

    sealed record Resolution(ResolvedBearerRoute[] Routes, HashSet<string> Issuers);
}
