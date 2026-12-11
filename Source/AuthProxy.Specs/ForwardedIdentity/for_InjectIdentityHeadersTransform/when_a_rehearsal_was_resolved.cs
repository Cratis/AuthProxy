// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Rehearsals;
using Microsoft.Extensions.DependencyInjection;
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
    [InlineData("signed", "Staging", "narrow")]
    [InlineData("asymmetric", null, null)]
    [InlineData("unsigned", null, null)]
    public async Task should_write_it_only_where_the_proof_covers_it(string service, string? rehearsal, string? permission)
    {
        var context = ContextFor(service);
        context.HttpContext.SetForwardedRehearsal(new("Staging", "v1.0123456789abcdef.BQ", OverridePermission.Narrow));
        context.ProxyRequest.Headers.TryAddWithoutValidation(Headers.Rehearsal, "caller-chosen");

        await new InjectIdentityHeadersTransform().ApplyAsync(context);

        Value(context.ProxyRequest, Headers.Rehearsal).ShouldEqual(rehearsal);
        Value(context.ProxyRequest, Headers.AvailabilityOverridePermission).ShouldEqual(permission);
    }

    static RequestTransformContext ContextFor(string service)
    {
        var configuration = new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service>
            {
                ["signed"] = new() { ForwardedIdentity = new() { Version = "v1" } },
                ["asymmetric"] = new() { ForwardedIdentity = new() { Version = "v2" } },
                ["unsigned"] = new(),
            }
        };
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(configuration);
        var context = new RequestTransformContext
        {
            HttpContext = new DefaultHttpContext { RequestServices = new ServiceCollection().AddSingleton(monitor).BuildServiceProvider() },
            ProxyRequest = new(HttpMethod.Get, "https://backend.example/orders"),
        };
        context.HttpContext.User = new(new ClaimsIdentity([new Claim("oid", "u")], "aad"));
        var route = new RouteModel(
            new RouteConfig
            {
                RouteId = $"{service}-route",
                ClusterId = $"{service}-cluster",
                Metadata = new Dictionary<string, string> { [ServiceSelection.RouteMetadataKey] = service },
                Match = new() { Path = "/{**catch-all}" }
            },
            new ClusterState($"{service}-cluster"),
            HttpTransformer.Default);
        context.HttpContext.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(route), "proxied"));
        return context;
    }

    static string? Value(HttpRequestMessage request, string name) =>
        request.Headers.TryGetValues(name, out var values) ? values.Single() : null;
}
