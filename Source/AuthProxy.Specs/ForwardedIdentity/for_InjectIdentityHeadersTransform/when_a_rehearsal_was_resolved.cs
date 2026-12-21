// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Rehearsals;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;
using Yarp.ReverseProxy.Transforms;

namespace Cratis.AuthProxy.ForwardedIdentity.for_InjectIdentityHeadersTransform;

/// <summary>
/// The resolved rehearsal is written only for a service whose forwarded-identity proof covers it; any other service
/// could not tell it from a forgery and runs the request in production.
/// </summary>
public class when_a_rehearsal_was_resolved
{
    [Theory]
    [InlineData(true, "Staging", "narrow")]
    [InlineData(false, null, null)]
    public async Task should_write_it_only_where_the_proof_covers_it(bool snapshotRecorded, string? rehearsal, string? permission)
    {
        var context = Context();
        context.HttpContext.SetForwardedRehearsal(new("Staging", "v1.0123456789abcdef.BQ", OverridePermission.Narrow));
        if (snapshotRecorded)
        {
            context.HttpContext.Features.Set(new ForwardedIdentitySigningSnapshot(new() { Version = "v1" }, "Staging"));
        }
        context.ProxyRequest.Headers.TryAddWithoutValidation(Headers.Rehearsal, "caller-chosen");

        await new InjectIdentityHeadersTransform().ApplyAsync(context);

        Value(context.ProxyRequest, Headers.Rehearsal).ShouldEqual(rehearsal);
        Value(context.ProxyRequest, Headers.AvailabilityOverridePermission).ShouldEqual(permission);
    }

    static RequestTransformContext Context()
    {
        var context = new RequestTransformContext
        {
            HttpContext = new DefaultHttpContext(),
            ProxyRequest = new(HttpMethod.Get, "https://backend.example/orders"),
        };
        context.HttpContext.User = new(new ClaimsIdentity([new Claim("oid", "u")], "aad"));
        var route = new RouteModel(
            new RouteConfig
            {
                RouteId = "signed-route",
                ClusterId = "signed-cluster",
                Metadata = new Dictionary<string, string> { [ServiceSelection.RouteMetadataKey] = "signed" },
                Match = new() { Path = "/{**catch-all}" }
            },
            new ClusterState("signed-cluster"),
            HttpTransformer.Default);
        context.HttpContext.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(route), "proxied"));
        return context;
    }

    static string? Value(HttpRequestMessage request, string name) =>
        request.Headers.TryGetValues(name, out var values) ? values.Single() : null;
}
