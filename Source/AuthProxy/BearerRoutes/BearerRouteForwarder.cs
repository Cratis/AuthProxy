// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authorization;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Identity;
using Cratis.AuthProxy.Rehearsals;
using Cratis.AuthProxy.ReverseProxy;
using Cratis.AuthProxy.Telemetry;
using Microsoft.Extensions.Options;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Transforms;
using Yarp.ReverseProxy.Transforms.Builder;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Forwards bearer-route requests straight to the service backend.
/// </summary>
/// <remarks>
/// A bearer route does not go through the reverse-proxy route table, because everything that table's routes are
/// guarded by — the cookie session, provider selection, tenant selection, identity verification — is exactly what
/// a bearer route must not use. It forwards with the same default transforms (<c language="text">X-Forwarded-*</c>, header
/// copying), the same HTTP client configuration and the same timeouts as the table's routes, then replaces every identity header with what
/// <see cref="BearerForwardedIdentity"/> vouches for.
/// </remarks>
/// <param name="forwarder">The YARP forwarder.</param>
/// <param name="clientFactory">The YARP client factory, which applies the reverse proxy's own client configuration.</param>
/// <param name="transformBuilder">The YARP transform builder.</param>
/// <param name="config">The current configuration, including the backend's activity timeout.</param>
/// <param name="logger">The logger.</param>
/// <param name="roles">Asks the service's role authorities about the caller; without it no roles are added.</param>
public sealed class BearerRouteForwarder(
    IHttpForwarder forwarder,
    IForwarderHttpClientFactory clientFactory,
    ITransformBuilder transformBuilder,
    IOptionsMonitor<C.AuthProxy> config,
    ILogger<BearerRouteForwarder> logger,
    BearerRouteRoles? roles = null) : IBearerRouteForwarder, IDisposable
{
    readonly HttpTransformer _transformer = transformBuilder.Create(context =>
    {
        context.RequestTransforms.Add(new BearerRouteHeadersTransform());
        context.AddRequestTransform(transform => transform.HttpContext.Items[BearerRouteDefaults.ForwardedIdentityItemKey] is BearerForwardedIdentity
            ? new ForwardedIdentitySigningTargetTransform(ForwardedIdentityFlow.BearerRoute).ApplyAsync(transform)
            : ValueTask.CompletedTask);
    });

    readonly HttpMessageInvoker _invoker = clientFactory.CreateClient(new ForwarderHttpClientContext
    {
        ClusterId = "bearer-routes",
        OldConfig = HttpClientConfig.Empty,
        OldMetadata = null,
        OldClient = null,
        NewConfig = HttpClientConfig.Empty,
        NewMetadata = null,
    });

    /// <inheritdoc/>
    public async Task Forward(HttpContext context, ResolvedBearerRoute route, BearerForwardedIdentity? identity)
    {
        var isRehearsal = identity?.Rehearsal is not null;
        var current = (isRehearsal ? route.OptionsSnapshot : null) ?? OptionsForRequest(context);
        current.Services.TryGetValue(route.ServiceName, out var service);
        if (isRehearsal && !CanForwardRehearsal(route, service))
        {
            MachineResponse.RehearsalUnsupported(context);
            return;
        }

        context.Items[BearerRouteDefaults.OptionsSnapshotItemKey] = current;
        if (service is null || !CanForward(context.Request, service))
        {
            logger.ForwardingPathRefused(context.Request.Method, RequestPathRedaction.Redact(context.Request.Path), route.ServiceName);
            await UniformDenial.Write(context);
            return;
        }

        if (identity is not null && !await AddAuthorityRoles(context, route, service, identity))
        {
            return;
        }

        if (identity is null)
        {
            context.Items.Remove(BearerRouteDefaults.ForwardedIdentityItemKey);
        }
        else
        {
            context.Items[BearerRouteDefaults.ForwardedIdentityItemKey] = identity;
        }

        context.Items[BearerRouteDefaults.ServiceItemKey] = route.ServiceName;

        var requestConfig = new ForwarderRequestConfig
        {
            ActivityTimeout = service.Backend?.ActivityTimeout
                ?? service.ActivityTimeout
                ?? current.ActivityTimeout
                ?? C.AuthProxy.DefaultActivityTimeout,
        };
        var error = await forwarder.SendAsync(context, route.BackendBaseUrl, _invoker, requestConfig, _transformer);
        if (error != ForwarderError.None)
        {
            AuthProxyTelemetry.UpstreamFailed(error);
            logger.BearerRouteForwardingFailed(
                context.Features.Get<IForwarderErrorFeature>()?.Exception,
                route.Prefix,
                route.ServiceName,
                error);
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _invoker.Dispose();

    static bool CanForwardRehearsal(ResolvedBearerRoute route, C.Service? service) =>
        route.OptionsSnapshot is not null
        && string.Equals(route.BackendBaseUrl, service?.Backend?.BaseUrl, StringComparison.Ordinal)
        && RehearsalHeaders.AreForwardedTo(service);

    static bool CanForward(HttpRequest request, C.Service service) =>
        !FreshAuthenticationPolicy.RefusesBearerRequest(request, service)
        && ForwardingPathPolicy.Evaluate(request, service, request.Path) == ForwardingPathRefusal.None;

    C.AuthProxy OptionsForRequest(HttpContext context) =>
        context.Items[BearerRouteDefaults.OptionsSnapshotItemKey] as C.AuthProxy ?? config.CurrentValue;

    /// <summary>
    /// Adds the roles the service's role authorities grant the caller, or refuses the request when a Required one does not admit it.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="route">The route the request arrived on.</param>
    /// <param name="service">The route's service.</param>
    /// <param name="identity">What AuthProxy vouches for about the caller; its principal receives the roles.</param>
    /// <returns><see langword="true"/> when the request may be forwarded; otherwise <see langword="false"/>, with the refusal written.</returns>
    async Task<bool> AddAuthorityRoles(HttpContext context, ResolvedBearerRoute route, C.Service service, BearerForwardedIdentity identity)
    {
        if (roles is null || service.RoleAuthorities.Count == 0)
        {
            return true;
        }

        var answer = await roles.Resolve(context, route.ServiceName, service, identity);
        if (answer.IsRefused)
        {
            logger.BearerRouteRoleAuthorityRefused(route.Prefix, route.ServiceName, answer.RefusedBy!, answer.Reason.ToString());
            if (answer.Reason.IsUnavailable())
            {
                MachineResponse.Write(context, StatusCodes.Status503ServiceUnavailable, "service_unavailable");
            }
            else
            {
                MachineResponse.Write(context, StatusCodes.Status403Forbidden, "forbidden");
            }

            return false;
        }

        // The token's own roles were never forwarded; the authorities' are added to anonymous and authenticated.
        identity.Principal.UserRoles = [.. identity.Principal.UserRoles.Concat(answer.Roles).Distinct(StringComparer.Ordinal)];
        return true;
    }
}
