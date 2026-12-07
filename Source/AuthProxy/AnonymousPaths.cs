// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Buffers;
using System.Runtime.CompilerServices;
using Cratis.AuthProxy.ReverseProxy;
using Microsoft.AspNetCore.Http.Features;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Model;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy;

/// <summary>
/// Resolves the anonymous path prefixes declared in <see cref="C.Service.AnonymousPaths"/>.
/// </summary>
/// <remarks>
/// Four components have to agree on what counts as an anonymous path — <c language="text">SelectProviderMiddleware</c>
/// (do not serve the provider-selection page), <c language="text">TenantSelectionMiddleware</c> (do not serve the
/// tenant chooser to a signed-in caller who has not chosen one), <c language="text">TenancyMiddleware</c> (do not refuse
/// a caller with no resolvable tenant), and the reverse-proxy route table (do not apply the
/// authenticated-user authorization policy). If one disagreed the path would still be unreachable and the
/// disagreement would be silent, so they all resolve through here.
/// <para>
/// The middlewares match with <see cref="PathString.StartsWithSegments(PathString)"/> while the route
/// table matches an ASP.NET route template built from the same prefix. Those two agree only for a prefix
/// made of plain literal segments, which is what <see cref="AnonymousPathPolicy"/> enforces: anything else
/// is discarded rather than matched, so a prefix can never mean one thing to a middleware and another to
/// the router.
/// </para>
/// </remarks>
public static class AnonymousPaths
{
    /// <summary>The route metadata key for the selected anonymous path's declared prefix.</summary>
    internal const string PathPrefixMetadataKey = "Cratis.AuthProxy.AnonymousPathPrefix";

    /// <summary>The route metadata key marking an anonymous route whose caller Authorization header is forwarded.</summary>
    internal const string PassCallerAuthorizationMetadataKey = "Cratis.AuthProxy.PassCallerAuthorization";

    /// <summary>The server-selected anonymous route marker for final outbound transport.</summary>
    internal static readonly HttpRequestOptionsKey<bool> ForwardWithoutIdentity = new("Cratis.AuthProxy.AnonymousPath");

    /// <summary>The server-selected marker that the caller's Authorization header is forwarded on this anonymous route.</summary>
    internal static readonly HttpRequestOptionsKey<bool> PassCallerAuthorization = new("Cratis.AuthProxy.PassCallerAuthorization");

    /// <summary>
    /// The usable prefixes resolved for a configuration instance, so <see cref="Matches"/> does not re-parse
    /// every declared entry on every request. Weak keys, so a superseded configuration is collectable.
    /// </summary>
    static readonly ConditionalWeakTable<C.AuthProxy, string[]> _resolvedPrefixes = [];

    static readonly SearchValues<char> _schemeCharacters = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-.");

    static readonly object _routeDispositionKey = new();

    /// <summary>Records warned configured routes without keeping rebuilt routes alive.</summary>
    static readonly ConditionalWeakTable<RouteConfig, object> _warnedRoutes = [];

    /// <summary>
    /// Gets the usable, de-duplicated anonymous path prefixes declared by a single service.
    /// </summary>
    /// <param name="service">The service to read.</param>
    /// <returns>The service's anonymous path prefixes.</returns>
    public static IEnumerable<string> For(C.Service service) =>
        Evaluate(service)
            .Where(_ => _.IsUsable)
            .Select(_ => _.Prefix)
            .Distinct(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Evaluates every entry a service lists in <see cref="C.Service.PassCallerAuthorizationPaths"/>.
    /// </summary>
    /// <param name="service">The service to read.</param>
    /// <returns>One evaluation per listed entry, in declaration order.</returns>
    public static IEnumerable<AnonymousPathEvaluation> EvaluatePassCallerAuthorization(C.Service service) =>
        service.PassCallerAuthorizationPaths.Select(candidate =>
        {
            var rejection = AnonymousPathPolicy.Evaluate(candidate, out var prefix);
            return new AnonymousPathEvaluation(candidate ?? string.Empty, prefix, rejection);
        });

    /// <summary>
    /// Gets the usable anonymous prefixes of a service that also forward the caller's Authorization header.
    /// </summary>
    /// <param name="service">The service to read.</param>
    /// <returns>The prefixes both declared anonymous and listed for passthrough.</returns>
    public static IReadOnlySet<string> PassingCallerAuthorization(C.Service service)
    {
        var anonymous = For(service).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return EvaluatePassCallerAuthorization(service)
            .Where(_ => _.IsUsable && anonymous.Contains(_.Prefix))
            .Select(_ => _.Prefix)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Evaluates every entry a service declares, keeping the refused ones and the reason for each.
    /// </summary>
    /// <param name="service">The service to read.</param>
    /// <returns>One evaluation per declared entry, in declaration order.</returns>
    /// <remarks>
    /// <see cref="For(C.Service)"/> answers what is anonymous; this answers what was <em>asked</em> for and
    /// refused, which is the part an operator cannot otherwise see. A refusal is fail-closed, so nothing
    /// breaks loudly — the path simply keeps asking for a login — and without this the only symptom of a
    /// typo in a declared prefix is a surface that was meant to be public quietly not being.
    /// </remarks>
    public static IEnumerable<AnonymousPathEvaluation> Evaluate(C.Service service) =>
        service.AnonymousPaths.Select(candidate =>
        {
            var rejection = AnonymousPathPolicy.Evaluate(candidate, out var prefix);
            return new AnonymousPathEvaluation(candidate ?? string.Empty, prefix, rejection);
        });

    /// <summary>
    /// Determines whether the given request path is covered by a declared anonymous path prefix.
    /// </summary>
    /// <param name="path">The request path to evaluate.</param>
    /// <param name="config">The auth proxy configuration to read.</param>
    /// <returns><see langword="true"/> when the path is anonymous; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// This runs on every request through three middlewares, so the normalized prefixes are resolved once per
    /// configuration rather than re-parsed per call: <see cref="TryNormalize"/> trims and scans every declared
    /// entry, which was three passes over every entry on every request purely to arrive at the same strings.
    /// <para>
    /// Keyed on the configuration instance, so correctness does not depend on noticing a change.
    /// <see cref="Microsoft.Extensions.Options.IOptionsMonitor{T}"/> hands out a new instance when
    /// configuration reloads, which misses the cache and resolves again; the table holds its keys weakly, so a
    /// superseded configuration is collectable. A cache that had to be invalidated explicitly could leave a
    /// prefix anonymous after it was removed, which is the one failure mode worth engineering out here.
    /// </para>
    /// </remarks>
    public static bool Matches(PathString path, C.AuthProxy config)
    {
        var prefixes = _resolvedPrefixes.GetValue(config, Resolve);

        // Nothing declared is the case every deployment that never opts in is in, so it costs a length check.
        for (var i = 0; i < prefixes.Length; i++)
        {
            if (path.StartsWithSegments(prefixes[i]))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Normalizes a declared entry into a usable path prefix.
    /// </summary>
    /// <param name="candidate">The declared entry.</param>
    /// <param name="prefix">The normalized prefix when the entry is usable.</param>
    /// <returns><see langword="true"/> when the entry is usable; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// Every rejection is fail-closed — a discarded entry leaves the path authenticated, never the other
    /// way around. <see cref="AnonymousPathPolicy"/> owns the rules and the reason for each; this is the
    /// boolean form for callers that only need to know whether an entry survived.
    /// </remarks>
    public static bool TryNormalize(string? candidate, out string prefix) =>
        AnonymousPathPolicy.Evaluate(candidate, out prefix) == AnonymousPathRejection.None;

    /// <summary>Determines whether the server-selected proxy route is anonymous.</summary>
    /// <param name="context">The routed request.</param>
    /// <returns>True only for an anonymous proxy route.</returns>
    internal static bool IsAnonymousRoute(HttpContext context) => Disposition(context).Anonymous;

    /// <summary>Captures the authoritative route disposition after routing, before any bearer inspection.</summary>
    /// <param name="context">The routed request.</param>
    /// <param name="requireCanonicalPath">Whether to refuse ambiguous paths rather than warn.</param>
    /// <param name="logger">The request-boundary logger.</param>
    /// <returns>False when the selected route must be refused locally.</returns>
    internal static bool TryCaptureRouteDisposition(HttpContext context, bool requireCanonicalPath, ILogger logger)
    {
        if (Disposition(context).NonCanonicalRoute is not { } route)
        {
            return true;
        }

        if (requireCanonicalPath)
        {
            return false;
        }

        if (logger.IsEnabled(LogLevel.Warning) && _warnedRoutes.TryAdd(route, _routeDispositionKey))
        {
            logger.NonCanonicalAnonymousPathAllowed(route.RouteId, route.Metadata?.GetValueOrDefault(PathPrefixMetadataKey));
        }

        return true;
    }

    /// <summary>Restores the selected endpoint after the static-file middleware has had an endpoint-free request.</summary>
    /// <param name="context">The routed request.</param>
    internal static void RestoreSelectedEndpoint(HttpContext context) => context.SetEndpoint(Disposition(context).Endpoint);

    /// <summary>Determines whether the server-selected proxy route is anonymous and forwards the caller's Authorization header.</summary>
    /// <param name="context">The routed request.</param>
    /// <returns>True only for an anonymous route the operator listed for passthrough.</returns>
    internal static bool PassesCallerAuthorization(HttpContext context) => Disposition(context).PassesCallerAuthorization;

    static RouteDisposition Disposition(HttpContext context)
    {
        if (context.Items.TryGetValue(_routeDispositionKey, out var captured) && captured is RouteDisposition disposition)
        {
            return disposition;
        }

        var endpoint = context.GetEndpoint();
        var route = endpoint?.Metadata.GetMetadata<RouteModel>()?.Config;
        var anonymous = string.Equals(
            route?.AuthorizationPolicy,
            MicroserviceReverseProxyConfigProvider.AnonymousAuthorizationPolicy,
            StringComparison.OrdinalIgnoreCase);
        var metadata = route?.Metadata;
        var target = anonymous ? context.Features.Get<IHttpRequestFeature>()?.RawTarget : null;
        var passthrough = !string.IsNullOrEmpty(target) && string.Equals(
            metadata?.GetValueOrDefault(PassCallerAuthorizationMetadataKey),
            bool.TrueString,
            StringComparison.OrdinalIgnoreCase);
        var nonCanonicalRoute = anonymous && !MatchesSelectedRoute(context.Request, target, metadata) ? route : null;
        disposition = new RouteDisposition(endpoint, anonymous, passthrough, nonCanonicalRoute);
        context.Items[_routeDispositionKey] = disposition;
        return disposition;
    }

    static bool MatchesSelectedRoute(HttpRequest request, string? target, IReadOnlyDictionary<string, string>? metadata)
    {
        if (metadata is null || !metadata.TryGetValue(PathPrefixMetadataKey, out var prefix))
        {
            return false;
        }

        return request.Path.StartsWithSegments(prefix)
            && ForwardingPathPolicy.IsUnambiguous(request.Path)
            && MatchesRequestTarget(request, target)
            && MatchesMappedPath(request.Path, prefix, metadata.GetValueOrDefault(ServiceRoutes.StripPathPrefixMetadataKey));
    }

    static bool MatchesMappedPath(PathString path, PathString prefix, string? stripPrefix)
    {
        var mappedPrefix = ForwardingPathPolicy.EffectivePath(prefix, stripPrefix);
        var mappedPath = ForwardingPathPolicy.EffectivePath(path, stripPrefix);
        return ForwardingPathPolicy.IsUnambiguous(mappedPath)
            && (mappedPrefix == "/" || mappedPath.StartsWithSegments(mappedPrefix));
    }

    static bool MatchesRequestTarget(HttpRequest request, string? target)
    {
        if (string.IsNullOrEmpty(target))
        {
            return false;
        }

        var rawPath = OriginalPath(target);
        return rawPath.SequenceEqual(request.Path.ToUriComponent())
            || rawPath.SequenceEqual((request.PathBase + request.Path).ToUriComponent());
    }

    /// <summary>
    /// Extracts the path component of a raw request target without normalizing it. An origin-form target is
    /// the path itself; an absolute-form target (RFC 9112 section 3.2.2) has its scheme and authority removed.
    /// Any other shape yields a value that cannot match a request path.
    /// </summary>
    /// <param name="target">The raw request target.</param>
    /// <returns>The original path component, or a non-matching marker.</returns>
    static ReadOnlySpan<char> OriginalPath(string target)
    {
        var span = target.AsSpan();
        var queryIndex = span.IndexOf('?');
        if (queryIndex >= 0)
        {
            span = span[..queryIndex];
        }

        if (span.StartsWith("/"))
        {
            return span;
        }

        var schemeEnd = span.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0 || !IsScheme(span[..schemeEnd]))
        {
            return "*";
        }

        var afterAuthority = span[(schemeEnd + 3)..];
        var pathStart = afterAuthority.IndexOf('/');
        return pathStart < 0 ? "/" : afterAuthority[pathStart..];
    }

    static bool IsScheme(ReadOnlySpan<char> scheme) =>
        char.IsAsciiLetter(scheme[0]) && !scheme.ContainsAnyExcept(_schemeCharacters);

    static string[] Resolve(C.AuthProxy config) =>
        [.. config.Services.Values
            .SelectMany(For)
            .Distinct(StringComparer.OrdinalIgnoreCase)];

    sealed record RouteDisposition(Endpoint? Endpoint, bool Anonymous, bool PassesCallerAuthorization, RouteConfig? NonCanonicalRoute);
}
