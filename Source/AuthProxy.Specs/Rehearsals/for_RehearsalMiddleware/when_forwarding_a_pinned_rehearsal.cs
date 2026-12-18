// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text.Json;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.Authorization;
using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.BearerRoutes.Introspection;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.ReverseProxy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Transforms.Builder;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalMiddleware;

public class when_forwarding_a_pinned_rehearsal
{
    const string Service = "portal";
    const string Client = "machine";
    const string Prefix = "/api";
    const string Rehearsal = "Staging";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task should_refuse_a_pinned_rehearsal_without_sending_to_a_v2_backend(bool issuedToken)
    {
        using var backend = new RecordingBackend();
        await using var app = await Start(backend, issuedToken, reload: false);
        using var response = await Request(app, issuedToken);

        response.StatusCode.ShouldEqual(HttpStatusCode.Forbidden);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        body.RootElement.GetProperty("error").GetString().ShouldEqual("rehearsal_unsupported");
        backend.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task should_forward_the_rehearsal_with_its_original_proof_when_signing_reloads()
    {
        using var backend = new RecordingBackend();
        await using var app = await Start(backend, issuedToken: true, reload: true);
        using var response = await Request(app, issuedToken: true);

        response.StatusCode.ShouldEqual(HttpStatusCode.OK);
        var sent = Assert.Single(backend.Requests);
        sent.Rehearsal.ShouldEqual(Rehearsal);
        Assert.StartsWith("v3.preview.", sent.Proof, StringComparison.Ordinal);
    }

    static async Task<WebApplication> Start(RecordingBackend backend, bool issuedToken, bool reload)
    {
        var options = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        options.CurrentValue.Returns(Configuration(issuedToken, reload ? "v1" : "v2"));
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        builder.AddIngressAuthentication();
        builder.AddRehearsals();
        var selectionLock = Substitute.For<IRehearsalSelectionLock>();
        selectionLock.IsOpen.Returns(true);
        builder.Services.AddSingleton(selectionLock);
        builder.Services.AddSingleton(Substitute.For<IRehearsalConfirmations>());
        builder.Services.AddSingleton(Substitute.For<IBearerTokenValidator>());
        builder.Services.AddSingleton(Substitute.For<IBearerTokenIntrospector>());
        builder.Services.AddSingleton(Substitute.For<IAccessPolicy>());
        builder.Services.AddSingleton(Substitute.For<ITenantVerifier>());
        builder.Services.AddSingleton(Substitute.For<ITenantResolver>());
        builder.Services.AddSingleton(Substitute.For<IBearerRouteForwarder>());
        builder.SetupReverseProxy();
        builder.Services.AddSingleton<IForwarderHttpClientFactory>(services => new BackendClients(backend, reload ? services.GetRequiredService<IForwardedIdentitySigner>() : null));
        if (reload)
        {
            builder.Services.AddSingleton<ITransformProvider>(new ReloadOptions(() => options.CurrentValue.Returns(Configuration(issuedToken, "v2"))));
        }

        var app = builder.Build();
        if (issuedToken)
        {
            app.UseMiddleware<BearerRouteMiddleware>();
            app.UseAuthentication();
            app.UseMiddleware<BearerRouteAuthenticationMiddleware>();
        }
        else
        {
            app.Use((context, next) =>
            {
                UseActiveOnBehalfSession(context);
                return next(context);
            });
        }

        app.UseAuthorization();
        app.UseMiddleware<RehearsalMiddleware>();
        app.UseReverseProxy();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    static C.AuthProxy Configuration(bool issuedToken, string version) => new()
    {
        Rehearsals = new() { Clients = new Dictionary<string, string> { [Client] = Rehearsal } },
        Services = new Dictionary<string, C.Service>
        {
            [Service] = new()
            {
                Backend = new() { BaseUrl = "https://backend.test" },
                ClientCredentials = issuedToken ? new() { RoutePrefix = Prefix, VerificationPath = "/verify" } : null,
                BearerRoutes = issuedToken ? [new() { PathPrefix = Prefix, Issuers = [new() { Issuer = "https://issuer.test" }], Audiences = ["portal-api"] }] : [],
                ForwardedIdentity = new() { Version = version, Audience = "portal", KeyId = "preview", SecretBase64 = Convert.ToBase64String(new byte[32]) },
            },
        },
    };

    static void UseActiveOnBehalfSession(HttpContext context)
    {
        context.User = new(new ClaimsIdentity([new Claim("oid", "support")], "browser"));
        var principal = new ClientPrincipal { IdentityProvider = "aad", UserId = "represented" };
        var now = DateTimeOffset.UtcNow;
        var session = new OnBehalfSession("session", new("aad", "support", "Support"), "tenant", "represented", "issue", now, now.AddMinutes(5)) { Rehearsal = Rehearsal };
        var attestations = Substitute.For<IOnBehalfAttestations>();
        attestations.TryIssueForForward(session, Arg.Any<OnBehalfForward>(), Arg.Any<string>(), Arg.Any<string>(), out Arg.Any<string>())
            .Returns(call =>
            {
                call[4] = "test-assertion";
                return true;
            });
        context.SetOnBehalf(new(session, principal, "test-actor", attestations));
    }

    static async Task<HttpResponseMessage> Request(WebApplication app, bool issuedToken)
    {
        using var client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://portal.test{Prefix}/orders");
        if (issuedToken)
        {
            var protector = app.Services.GetRequiredService<ClientCredentialsTokenProtector>();
            var token = protector.CreateToken(new(Service, Prefix, new Uri("https://backend.test/verify")), Client, "tenant");
            request.Headers.Authorization = new("Bearer", token);
        }

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    sealed class ReloadOptions(Action reload) : ITransformProvider
    {
        public void ValidateRoute(TransformRouteValidationContext context)
        {
        }

        public void ValidateCluster(TransformClusterValidationContext context)
        {
        }

        public void Apply(TransformBuilderContext context) => context.RequestTransforms.Insert(0, new ReloadTransform(reload));
    }

    sealed class ReloadTransform(Action reload) : Yarp.ReverseProxy.Transforms.RequestTransform
    {
        public override ValueTask ApplyAsync(Yarp.ReverseProxy.Transforms.RequestTransformContext context)
        {
            reload();
            return ValueTask.CompletedTask;
        }
    }

    sealed class BackendClients(RecordingBackend backend, IForwardedIdentitySigner? signer) : IForwarderHttpClientFactory
    {
        public HttpMessageInvoker CreateClient(ForwarderHttpClientContext context) => new(signer is null
            ? backend
            : new ForwardedIdentitySigningHandler(signer, NullLogger.Instance) { InnerHandler = backend });
    }

    sealed class RecordingBackend : HttpMessageHandler
    {
        internal List<(string? Rehearsal, string? Proof)> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((Header(request, Headers.Rehearsal), Header(request, Headers.ForwardedIdentitySignature)));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }

        static string? Header(HttpRequestMessage request, string name) =>
            request.Headers.TryGetValues(name, out var values) ? values.Single() : null;
    }
}
