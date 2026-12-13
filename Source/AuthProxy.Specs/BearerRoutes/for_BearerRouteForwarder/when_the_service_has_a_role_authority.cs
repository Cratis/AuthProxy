// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.ForwardedIdentity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Transforms.Builder;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteForwarder;

/// <summary>
/// On a bearer route the roles the service's role authority grants are added to the forwarded principal, and a Required
/// authority that refuses stops the request before anything reaches the backend.
/// </summary>
public class when_the_service_has_a_role_authority : Specification
{
    [Theory]
    [InlineData(HttpStatusCode.OK, true, StatusCodes.Status200OK)]
    [InlineData(HttpStatusCode.Forbidden, false, StatusCodes.Status403Forbidden)]
    [InlineData(HttpStatusCode.ServiceUnavailable, false, StatusCodes.Status503ServiceUnavailable)]
    public async Task should_add_the_granted_roles_or_refuse(HttpStatusCode authorityStatus, bool forwarded, int status)
    {
        var service = new C.Service
        {
            Backend = new() { BaseUrl = "https://backend.example.test/" },
            BearerRoutes = [new() { PathPrefix = "/mcp", Issuers = [new() { Issuer = "https://issuer.example.test/" }], Audiences = ["api"], AcceptWithoutIdentityVerification = true }],
            RoleAuthorities = [new() { Name = "identity", Url = "https://identity.example.test/me", IdentityVerification = C.IdentityVerificationMode.Required }]
        };
        var config = new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["app"] = service } };
        var route = BearerRouteTable.All(config).Single();
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(config);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddReverseProxy();
        await using var provider = services.BuildServiceProvider();
        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(new AuthorityHandler(authorityStatus)));
        var signer = Substitute.For<IForwardedIdentitySigner>();
        signer.Sign(Arg.Any<HttpRequestMessage>(), Arg.Any<ForwardedIdentitySigningTarget>()).Returns(ForwardedIdentitySigningOutcome.NotConfigured);
        var roles = new BearerRouteRoles(clients, signer, new MemoryCache(new MemoryCacheOptions()), monitor, NullLogger<BearerRouteRoles>.Instance);
        var transport = Substitute.For<IHttpForwarder>();
        using var forwarder = new BearerRouteForwarder(transport, provider.GetRequiredService<IForwarderHttpClientFactory>(), provider.GetRequiredService<ITransformBuilder>(), monitor, NullLogger<BearerRouteForwarder>.Instance, roles);
        var identity = new BearerForwardedIdentity(
            new ClientPrincipal { IdentityProvider = "machines", UserId = "subject-1", UserRoles = ["anonymous", "authenticated"] },
            "tenant-a",
            [],
            "deploy-bot",
            ForwardAuthorizationHeader: false);
        var context = new DefaultHttpContext();
        context.Request.Path = "/mcp";
        context.Response.Body = new MemoryStream();

        await forwarder.Forward(context, route, identity);

        transport.ReceivedCalls().Any().ShouldEqual(forwarded);
        context.Response.StatusCode.ShouldEqual(status);
        if (forwarded)
        {
            identity.Principal.UserRoles.ShouldContainOnly(["anonymous", "authenticated", "Deployer"]);
        }
    }

    sealed class AuthorityHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(/*lang=json,strict*/ "{\"isAuthenticated\":true,\"isAuthorized\":true,\"roles\":[\"Deployer\"],\"details\":{}}")
            });
    }
}
