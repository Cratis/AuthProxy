// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.BearerRoutes.Introspection;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Rehearsals;
using Cratis.AuthProxy.Security.for_V2.given;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Transforms.Builder;

namespace Cratis.AuthProxy.Security.for_BearerRoutes;

public class when_rehearsal_signing_configuration_reloads
{
    const string Rehearsal = "preview";

    [Theory]
    [InlineData(null)]
    [InlineData("v2")]
    public async Task should_forward_the_rehearsal_to_the_original_destination_with_its_original_proof(string? reloadedVersion)
    {
        using var gate = new OAuthGrantGate();
        gate.Service.ForwardedIdentity = new()
        {
            Version = "v1",
            Audience = "backend",
            KeyId = "original-key",
            SecretBase64 = Convert.ToBase64String(new byte[32]),
        };
        gate.Introspector.Introspect(Arg.Any<string>(), Arg.Any<BearerTokenValidation>(), Arg.Any<ResolvedBearerIssuer>(), Arg.Any<CancellationToken>()).Returns(IntrospectionVerdict.Active);
        var selectionLock = Substitute.For<IRehearsalSelectionLock>();
        selectionLock.IsOpen.Returns(true);

        var services = new ServiceCollection().AddLogging().AddSingleton(gate.Options);
        services.AddReverseProxy();
        await using var provider = services.BuildServiceProvider();
        gate.Http.RequestServices = provider;
        gate.Http.Request.Method = HttpMethods.Get;
        gate.Http.Response.Body = Stream.Null;

        using var signer = new ForwardedIdentitySigner(gate.Options, TimeProvider.System, NullLogger<ForwardedIdentitySigner>.Instance);
        var backend = new Backend();
        var clientFactory = Substitute.For<IForwarderHttpClientFactory>();
        clientFactory.CreateClient(Arg.Any<ForwarderHttpClientContext>()).Returns(_ => new HttpMessageInvoker(
            new ForwardedIdentitySigningHandler(signer, NullLogger.Instance) { InnerHandler = backend }));
        using var forwarder = new BearerRouteForwarder(
            provider.GetRequiredService<IHttpForwarder>(),
            clientFactory,
            provider.GetRequiredService<ITransformBuilder>(),
            gate.Options,
            NullLogger<BearerRouteForwarder>.Instance);
        gate.Forwarder.Forward(Arg.Any<HttpContext>(), Arg.Any<ResolvedBearerRoute>(), Arg.Any<BearerForwardedIdentity>()).Returns(call =>
        {
            gate.Options.CurrentValue.Returns(new C.AuthProxy
            {
                Services = new Dictionary<string, C.Service>
                {
                    ["app"] = new()
                    {
                        Backend = new() { BaseUrl = "https://reloaded.example.test" },
                        ForwardedIdentity = reloadedVersion is null ? null : new() { Version = reloadedVersion },
                    },
                },
            });
            return forwarder.Forward(call.Arg<HttpContext>(), call.Arg<ResolvedBearerRoute>(), call.Arg<BearerForwardedIdentity>());
        });

        await gate.Invoke(gate.Mint(claims => claims["scope"] = $"read rehearsal:{Rehearsal}"), selectionLock);

        var sent = Assert.Single(backend.Requests);
        Assert.Equal("https://backend.example.test/api/resource", sent.Uri?.AbsoluteUri);
        Assert.Equal(Rehearsal, sent.Rehearsal);
        Assert.StartsWith("v3.original-key.", sent.Proof, StringComparison.Ordinal);
    }

    sealed class Backend : HttpMessageHandler
    {
        internal List<(Uri? Uri, string? Rehearsal, string? Proof)> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((request.RequestUri, GetHeader(request, Headers.Rehearsal), GetHeader(request, Headers.ForwardedIdentitySignature)));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }

        static string? GetHeader(HttpRequestMessage request, string name) =>
            request.Headers.TryGetValues(name, out var values) ? values.Single() : null;
    }
}
