// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Transforms.Builder;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteForwarder;

public class when_a_reload_denies_a_previously_resolved_bearer_path
{
    const string Path = "/api/resource";

    [Fact]
    public async Task should_refuse_without_sending_a_non_rehearsal_request()
    {
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(Configuration(denyPath: false));
        var route = BearerRouteTable.All(monitor.CurrentValue).Single();
        monitor.CurrentValue.Returns(Configuration(denyPath: true));

        var services = new ServiceCollection().AddLogging();
        services.AddReverseProxy();
        await using var provider = services.BuildServiceProvider();
        var transport = Substitute.For<IHttpForwarder>();
        using var forwarder = new BearerRouteForwarder(
            transport,
            provider.GetRequiredService<IForwarderHttpClientFactory>(),
            provider.GetRequiredService<ITransformBuilder>(),
            monitor,
            NullLogger<BearerRouteForwarder>.Instance);
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Path = Path;
        context.Response.Body = Stream.Null;
        var identity = new BearerForwardedIdentity(new() { UserId = "person", UserDetails = "person", IdentityProvider = "test" }, "tenant-a", [], null, false);

        await forwarder.Forward(context, route, identity);

        transport.ReceivedCalls().ShouldBeEmpty();
        context.Response.StatusCode.ShouldEqual(StatusCodes.Status404NotFound);
    }

    static C.AuthProxy Configuration(bool denyPath) => new()
    {
        Services = new Dictionary<string, C.Service>
        {
            ["app"] = new()
            {
                Backend = new() { BaseUrl = "https://backend.example.test" },
                DeniedPaths = denyPath ? [new() { Path = Path }] : [],
                BearerRoutes = [new()
                {
                    PathPrefix = "/api",
                    Issuers = [new() { Issuer = "https://issuer.example.test" }],
                    Audiences = ["api"],
                }],
            },
        },
    };
}
