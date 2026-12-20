// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ReverseProxy;
using Microsoft.Extensions.Options;
using Yarp.ReverseProxy.Model;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Resolves which configured service should handle a client-credentials request.
/// </summary>
/// <param name="config">Provides the current AuthProxy configuration.</param>
/// <param name="logger">The logger.</param>
public class ClientCredentialsServiceResolver(
    IOptionsMonitor<C.AuthProxy> config,
    ILogger<ClientCredentialsServiceResolver> logger)
{
    /// <summary>
    /// The OAuth error description returned to callers when a service cannot be resolved by name.
    /// Deliberately generic so unauthenticated callers cannot enumerate configured service names.
    /// </summary>
    const string UnresolvedServiceErrorDescription = "The requested service is not available for client credentials.";

    /// <summary>
    /// Tries to resolve the target service for a token request.
    /// </summary>
    /// <param name="serviceName">The requested service name, if provided by the caller.</param>
    /// <param name="service">The resolved service configuration.</param>
    /// <param name="errorDescription">The OAuth error description to return when resolution fails.</param>
    /// <returns><see langword="true"/> if a service was resolved; otherwise <see langword="false"/>.</returns>
    public bool TryResolveForTokenRequest(
        string? serviceName,
        out ConfiguredClientCredentialsService service,
        out string errorDescription)
    {
        var configuredServices = GetConfiguredServices().ToArray();
        if (configuredServices.Length == 0)
        {
            logger.NoServicesConfiguredForClientCredentials();
            return RefuseTokenRequest(UnresolvedServiceErrorDescription, out service, out errorDescription);
        }

        if (!string.IsNullOrWhiteSpace(serviceName))
        {
            var namedService = FindByName(configuredServices, serviceName);
            if (namedService is not null) return AcceptTokenRequest(namedService, out service, out errorDescription);

            logger.RequestedServiceNotConfiguredForClientCredentials(serviceName);
            return RefuseTokenRequest(UnresolvedServiceErrorDescription, out service, out errorDescription);
        }

        if (configuredServices.Length == 1) return AcceptTokenRequest(configuredServices[0], out service, out errorDescription);

        return RefuseTokenRequest("Multiple services are configured for client credentials. Specify the 'service' form field.", out service, out errorDescription);
    }

    /// <summary>
    /// Tries to resolve the target service for an authenticated bearer request.
    /// </summary>
    /// <param name="request">The incoming HTTP request.</param>
    /// <param name="service">The resolved service configuration.</param>
    /// <returns><see langword="true"/> if a service was resolved; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// The routed service must enable client credentials and permit the incoming path. A host or path prefix
    /// can route a request to a different service than the one its <c language="text">Service-ID</c> header names,
    /// and only a token scoped to the routed service can authenticate that request.
    /// </remarks>
    public bool TryResolveForRequest(HttpRequest request, out ConfiguredClientCredentialsService service)
    {
        var routed = ServiceRoutes.Resolve(request, config.CurrentValue);
        if (routed is null)
        {
            if (request.HttpContext.GetEndpoint()?.Metadata.GetMetadata<RouteModel>() is not null)
            {
                // A selected proxy endpoint is authoritative, even if its service is no longer configured.
                // Never authenticate it as a caller-selected service or the sole client-credentials candidate.
                service = default!;
                return false;
            }

            return TryResolveCandidate(request, out service);
        }

        service = GetConfiguredServices().FirstOrDefault(_ =>
            string.Equals(_.Name, routed.Name, StringComparison.OrdinalIgnoreCase)
            && request.Path.StartsWithSegments(new PathString(_.RoutePrefix), StringComparison.OrdinalIgnoreCase))!;

        return service is not null;
    }

    /// <summary>Resolves the configured verification endpoint against the service backend.</summary>
    /// <param name="baseUrl">The backend base URL.</param>
    /// <param name="verificationPath">The absolute verification URL or backend-relative path.</param>
    /// <returns>The endpoint used by the verifier, or null when it cannot be resolved.</returns>
    internal static Uri? CreateVerificationUri(string baseUrl, string verificationPath)
    {
        if (Uri.TryCreate(verificationPath, UriKind.Absolute, out var absoluteUri) && IsHttp(absoluteUri))
        {
            return absoluteUri;
        }
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var backendUri) || !IsHttp(backendUri))
        {
            return null;
        }
        return Uri.TryCreate(backendUri, verificationPath, out var relativeUri) && IsHttp(relativeUri)
            ? relativeUri
            : null;
    }

    /// <summary>Normalizes a configured client-credentials route prefix the way the token request and the bearer check read it.</summary>
    /// <param name="routePrefix">The configured route prefix.</param>
    /// <returns>The normalized prefix; <c language="text">/api</c> when none is configured.</returns>
    internal static string NormalizeRoutePrefix(string routePrefix)
    {
        var normalized = string.IsNullOrWhiteSpace(routePrefix)
            ? "/api"
            : routePrefix.Trim();

        if (!normalized.StartsWith('/'))
        {
            normalized = $"/{normalized}";
        }

        return normalized.Length > 1
            ? normalized.TrimEnd('/')
            : normalized;
    }

    static bool IsHttp(Uri uri) => uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps;

    IEnumerable<ConfiguredClientCredentialsService> GetConfiguredServices()
    {
        foreach (var (name, service) in config.CurrentValue.Services)
        {
            if (service.Backend is null || service.ClientCredentials is null)
            {
                continue;
            }

            var routePrefix = NormalizeRoutePrefix(service.ClientCredentials.RoutePrefix);
            var verificationUri = CreateVerificationUri(service.Backend.BaseUrl, service.ClientCredentials.VerificationPath);
            if (verificationUri is null)
            {
                continue;
            }

            yield return new ConfiguredClientCredentialsService(name, routePrefix, verificationUri)
            {
                RefreshTokenFamilyLifetime = service.ClientCredentials.RefreshTokenFamilyLifetime,
            };
        }
    }

    static bool AcceptTokenRequest(ConfiguredClientCredentialsService resolved, out ConfiguredClientCredentialsService service, out string errorDescription)
    {
        service = resolved;
        errorDescription = string.Empty;
        return true;
    }

    static bool RefuseTokenRequest(string description, out ConfiguredClientCredentialsService service, out string errorDescription)
    {
        service = default!;
        errorDescription = description;
        return false;
    }

    static ConfiguredClientCredentialsService? FindByName(IEnumerable<ConfiguredClientCredentialsService> services, string name) =>
        services.FirstOrDefault(_ => string.Equals(_.Name, name, StringComparison.OrdinalIgnoreCase));

    static string? GetRequestedService(HttpRequest request)
    {
        var requestedService = ServiceSelection.FromHeaders(request.Headers);
        return string.IsNullOrWhiteSpace(requestedService)
            ? request.Query["service"].FirstOrDefault()
            : requestedService;
    }

    bool TryResolveCandidate(HttpRequest request, out ConfiguredClientCredentialsService service)
    {
        var candidates = GetConfiguredServices()
            .Where(_ => request.Path.StartsWithSegments(new PathString(_.RoutePrefix), StringComparison.OrdinalIgnoreCase))
            .ToArray();

        var requestedService = candidates.Length == 0 ? null : GetRequestedService(request);
        var resolved = SelectCandidate(candidates, requestedService);
        service = resolved!;
        return resolved is not null;
    }

    static ConfiguredClientCredentialsService? SelectCandidate(ConfiguredClientCredentialsService[] candidates, string? requestedService)
    {
        if (!string.IsNullOrWhiteSpace(requestedService)) return FindByName(candidates, requestedService);
        return candidates.Length == 1 ? candidates[0] : null;
    }
}
