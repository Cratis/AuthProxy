// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Identity;
using Cratis.AuthProxy.Rehearsals;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Transforms;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Replaces every identity header of a bearer-route request with what AuthProxy vouches for.
/// </summary>
/// <remarks>
/// Every inbound copy of a header a backend trusts is removed first — the principal set, <c language="text">Tenant-ID</c>,
/// and the token client and scope headers — so a caller cannot add to what the token says. The
/// <c language="text">Cookie</c> header is removed because a bearer route does not use browser sessions, and a backend must
/// not be able to fall back to one. <c language="text">Authorization</c> is removed unless the route asks for it: the
/// backend receives the principal AuthProxy vouches for, not the credential.
/// </remarks>
public class BearerRouteHeadersTransform : RequestTransform
{
    /// <inheritdoc/>
    public override ValueTask ApplyAsync(RequestTransformContext context)
    {
        var headers = context.ProxyRequest.Headers;
        SpoofableHeaders.Strip(headers);
        ((IDictionary<string, object?>)context.ProxyRequest.Options).Remove(ForwardedIdentity.ForwardedIdentityTrustedContext.OptionsKey.Key);
        headers.Remove(Headers.ServiceId);
        headers.Remove(Headers.LegacyServiceId);
        headers.Remove(HeaderNames.Cookie);
        headers.Remove("X-Forwarded-Proto");
        headers.TryAddWithoutValidation("X-Forwarded-Proto", context.HttpContext.Request.Scheme);

        var identity = context.HttpContext.Items.TryGetValue(BearerRouteDefaults.ForwardedIdentityItemKey, out var item)
            ? item as BearerForwardedIdentity
            : null;

        var passThrough = context.HttpContext.Items.TryGetValue(BearerRouteDefaults.PassThroughAuthorizationItemKey, out var marker) && marker is true;
        if (identity?.ForwardAuthorizationHeader != true && !passThrough)
        {
            headers.Authorization = null;
        }

        if (identity is null)
        {
            return ValueTask.CompletedTask;
        }

        if (identity.TrustedContext is { } trusted)
        {
            context.ProxyRequest.Options.Set(ForwardedIdentity.ForwardedIdentityTrustedContext.OptionsKey, trusted);
        }

        context.ProxyRequest.SetMicrosoftIdentityHeaders(identity.Principal);
        var tenantId = HeaderValue.ToTransportValue(identity.TenantId);
        headers.TryAddWithoutValidation(Headers.TenantId, tenantId);
        headers.TryAddWithoutValidation(Headers.LegacyTenantId, tenantId);
        if (identity.Scopes.Count > 0)
        {
            headers.TryAddWithoutValidation(Headers.TokenScope, HeaderValue.ToTransportValue(string.Join(' ', identity.Scopes)));
        }

        if (!string.IsNullOrWhiteSpace(identity.ClientId))
        {
            headers.TryAddWithoutValidation(Headers.TokenClientId, HeaderValue.ToTransportValue(identity.ClientId));
        }

        var service = context.HttpContext.Items[BearerRouteDefaults.ServiceItemKey] as string;
        if (service is not null)
        {
            var value = HeaderValue.ToTransportValue(service);
            context.ProxyRequest.Headers.TryAddWithoutValidation(Headers.ServiceId, value);
            context.ProxyRequest.Headers.TryAddWithoutValidation(Headers.LegacyServiceId, value);
        }

        ApplySigningSnapshot(context, service, identity.Rehearsal);
        return ValueTask.CompletedTask;
    }

    static void ApplySigningSnapshot(RequestTransformContext context, string? service, string? rehearsal)
    {
        var configuration = context.HttpContext.Items[BearerRouteDefaults.OptionsSnapshotItemKey] as C.AuthProxy;
        var settings = service is not null && configuration is not null && configuration.Services.TryGetValue(service, out var selected)
            ? selected.ForwardedIdentity
            : null;
        context.ProxyRequest.Options.Set(ForwardedIdentitySigningSnapshot.OptionsKey, new(settings, rehearsal));

        if (rehearsal is not null && settings?.Version == "v1")
        {
            RehearsalHeaders.Apply(context.ProxyRequest.Headers, new(rehearsal, null, OverridePermission.None));
        }
    }
}
