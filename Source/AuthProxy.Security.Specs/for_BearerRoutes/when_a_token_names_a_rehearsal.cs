// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;
using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.BearerRoutes.Introspection;
using Cratis.AuthProxy.Rehearsals;
using Cratis.AuthProxy.Security.for_V2.given;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Yarp.ReverseProxy.Transforms;

namespace Cratis.AuthProxy.Security.for_BearerRoutes;

public class when_a_token_names_a_rehearsal
{
    const string Rehearsal = "preview";

    [Theory]
    [InlineData("v2", "scope")]
    [InlineData(null, "scope")]
    [InlineData("v2", "role")]
    [InlineData("v2", "roles")]
    [InlineData("v2", "deployment")]
    public async Task should_refuse_without_forwarding_when_the_target_cannot_carry_the_rehearsal(string? signingVersion, string selector)
    {
        using var gate = CreateGate(signingVersion);
        await using var body = new MemoryStream();
        gate.Http.Response.Body = body;

        await InvokeWithRehearsal(gate, selector);

        Assert.Equal(StatusCodes.Status403Forbidden, gate.Http.Response.StatusCode);
        await gate.Forwarder.DidNotReceiveWithAnyArgs().Forward(default!, default!, default);
        Assert.Equal("no-store", gate.Http.Response.Headers.CacheControl.ToString());
        Assert.Equal("application/json", gate.Http.Response.ContentType);
        await gate.Http.Response.BodyWriter.FlushAsync(TestContext.Current.CancellationToken);
        body.Position = 0;
        using var error = await JsonDocument.ParseAsync(body, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("rehearsal_unsupported", error.RootElement.GetProperty("error").GetString());
    }

    [Theory]
    [InlineData("scope")]
    [InlineData("role")]
    [InlineData("roles")]
    [InlineData("deployment")]
    public async Task should_forward_the_rehearsal_header_to_a_v1_target(string selector)
    {
        using var gate = CreateGate("v1");
        var options = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        options.CurrentValue.Returns(new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["app"] = gate.Service } });
        await using var services = new ServiceCollection().AddSingleton(options).BuildServiceProvider();
        gate.Http.RequestServices = services;
        using var outbound = new HttpRequestMessage(HttpMethod.Post, "https://backend.example.test/api/resource");
        gate.Forwarder.Forward(Arg.Any<HttpContext>(), Arg.Any<ResolvedBearerRoute>(), Arg.Any<BearerForwardedIdentity>()).Returns(async call =>
        {
            var context = call.ArgAt<HttpContext>(0);
            context.Items[BearerRouteDefaults.ServiceItemKey] = call.ArgAt<ResolvedBearerRoute>(1).ServiceName;
            context.Items[BearerRouteDefaults.ForwardedIdentityItemKey] = call.ArgAt<BearerForwardedIdentity>(2);
            await new BearerRouteHeadersTransform().ApplyAsync(new RequestTransformContext { HttpContext = context, ProxyRequest = outbound });
        });

        await InvokeWithRehearsal(gate, selector);

        Assert.Equal(Rehearsal, Assert.Single(outbound.Headers.GetValues(Headers.Rehearsal)));
    }

    static OAuthGrantGate CreateGate(string? signingVersion)
    {
        var gate = new OAuthGrantGate();
        gate.Service.ForwardedIdentity = signingVersion is null ? null : new() { Version = signingVersion };
        gate.Introspector.Introspect(Arg.Any<string>(), Arg.Any<BearerTokenValidation>(), Arg.Any<ResolvedBearerIssuer>(), Arg.Any<CancellationToken>()).Returns(IntrospectionVerdict.Active);
        return gate;
    }

    static Task InvokeWithRehearsal(OAuthGrantGate gate, string selector)
    {
        if (selector == "deployment")
        {
            gate.Route.Rehearsals = new() { ClaimType = selector };
            gate.Route.ClaimMappings = new Dictionary<string, string> { ["Deployment"] = "projected_deployment" };
        }

        var selectionLock = Substitute.For<IRehearsalSelectionLock>();
        selectionLock.IsOpen.Returns(true);
        gate.Http.Request.Method = HttpMethods.Post;
        var token = gate.Mint(claims =>
        {
            claims[selector] = selector switch
            {
                "deployment" => Rehearsal,
                "role" => $"rehearsal:{Rehearsal}",
                "roles" => new[] { "reader", $"rehearsal:{Rehearsal}" },
                _ => $"read rehearsal:{Rehearsal}",
            };
            claims["projected_deployment"] = "other-preview";
        });
        return gate.Invoke(token, selectionLock);
    }
}
