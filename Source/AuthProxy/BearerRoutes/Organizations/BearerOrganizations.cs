// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Identity;
using Microsoft.Extensions.Caching.Memory;

namespace Cratis.AuthProxy.BearerRoutes.Organizations;

/// <summary>
/// Chooses, for a validated bearer token, the organization the request works in, and proves the person belongs to it.
/// </summary>
/// <param name="httpClientFactory">The HTTP client factory.</param>
/// <param name="signer">The per-flow forwarded-identity signer.</param>
/// <param name="memoryCache">The cache of membership answers.</param>
/// <param name="logger">The logger.</param>
public class BearerOrganizations(
    IHttpClientFactory httpClientFactory,
    IForwardedIdentitySigner signer,
    IMemoryCache memoryCache,
    ILogger<BearerOrganizations> logger)
{
    static readonly JsonSerializerOptions _json = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// Chooses the organization, or reports why none can be chosen.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <param name="route">The route it arrived on, which has <see cref="Configuration.BearerRoute.Organizations"/> set.</param>
    /// <param name="identity">What AuthProxy vouches for, before the organization is chosen.</param>
    /// <returns>The choice, or <see langword="null"/> when the service could not answer.</returns>
    public virtual async Task<OrganizationChoice?> Choose(HttpContext context, ResolvedBearerRoute route, BearerForwardedIdentity identity)
    {
        var options = route.Route.Organizations!;
        var membership = await Membership(context, route, options, identity);
        if (membership is null)
        {
            return null;
        }

        var header = string.IsNullOrWhiteSpace(options.Header) ? Configuration.BearerRouteOrganizations.DefaultHeader : options.Header;
        var requested = context.Request.Headers[header].ToArray().Where(_ => !string.IsNullOrEmpty(_)).Cast<string>().ToList();
        return OrganizationChoice.From(requested, membership.Default, membership.Organizations);
    }

    static string Key(ResolvedBearerRoute route, BearerForwardedIdentity identity)
    {
        var material = $"{route.ServiceName}\n{identity.Principal.IdentityProvider}\n{identity.Principal.UserId}\n{identity.TenantId}";
        return "bearer-organizations:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }

    async Task<PersonOrganizations?> Membership(HttpContext context, ResolvedBearerRoute route, Configuration.BearerRouteOrganizations options, BearerForwardedIdentity identity)
    {
        var key = Key(route, identity);
        if (options.CacheSeconds > 0 && memoryCache.TryGetValue(key, out PersonOrganizations? cached) && cached is not null)
        {
            return cached;
        }

        var answer = await Ask(context, route, options, identity);
        if (answer is not null && options.CacheSeconds > 0)
        {
            memoryCache.Set(key, answer, TimeSpan.FromSeconds(options.CacheSeconds));
        }

        return answer;
    }

    async Task<PersonOrganizations?> Ask(HttpContext context, ResolvedBearerRoute route, Configuration.BearerRouteOrganizations options, BearerForwardedIdentity identity)
    {
        var url = route.BackendBaseUrl.TrimEnd('/') + "/" + options.Endpoint.TrimStart('/');
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.SetMicrosoftIdentityHeaders(identity.Principal);
        var tenant = HeaderValue.ToTransportValue(identity.TenantId);
        request.Headers.Add(Headers.TenantId, tenant);
        request.Headers.Add(Headers.LegacyTenantId, tenant);

        try
        {
            var signing = signer.Sign(request, new(ForwardedIdentityFlow.IdentityDetails, route.ServiceName));
            if (signing == ForwardedIdentitySigningOutcome.Refused)
            {
                logger.OrganizationsNotSigned(route.ServiceName);
                return null;
            }

            using var client = signing == ForwardedIdentitySigningOutcome.SignatureCreated
                ? httpClientFactory.CreateClient(ForwardedIdentityServiceCollectionExtensions.HttpClientName)
                : httpClientFactory.CreateClient();
            using var response = await client.SendAsync(request, context.RequestAborted);
            if (response.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.Unauthorized)
            {
                return new(null, []);
            }

            if (!response.IsSuccessStatusCode)
            {
                logger.OrganizationsEndpointFailed(route.ServiceName, (int)response.StatusCode);
                return null;
            }

            return Read(await response.Content.ReadAsStringAsync(context.RequestAborted));
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.OrganizationsEndpointUnavailable(route.ServiceName, exception.GetType().Name);
            return null;
        }
    }

    static PersonOrganizations? Read(string body)
    {
        try
        {
            var answer = JsonSerializer.Deserialize<Answer>(body, _json);
            if (answer?.Organizations is null)
            {
                return null;
            }

            var ids = answer.Organizations
                .Select(_ => _.Id)
                .Where(_ => Tenancy.TenantIdentifier.IsUsable(_))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            return new(answer.Default, ids);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    sealed record Answer(string? Default, List<Organization>? Organizations);

    sealed record Organization(string Id, string? Name);
}
