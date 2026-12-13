// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Collections.Concurrent;
using System.Net;
using Cratis.AuthProxy.ForwardedIdentity;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteRoles.given;

/// <summary>
/// A service with one role authority, asked about callers of its bearer routes, and an authority whose answer a spec
/// controls and whose requests are recorded.
/// </summary>
public class a_service_with_a_role_authority : Specification
{
    protected const string TenantId = "tenant-a";

    protected C.AuthProxy _config;
    protected C.Service _service;
    protected C.RoleAuthority _authority;
    protected ConcurrentQueue<HttpRequestMessage> _requests;
    protected Func<HttpResponseMessage> _answer;
    protected BearerRouteRoles _roles;

    void Establish()
    {
        _authority = new C.RoleAuthority { Name = "identity", Url = "https://identity.example.com/.cratis/access/product/me" };
        _service = new C.Service
        {
            Backend = new C.ServiceEndpoint { BaseUrl = "https://backend.example.com" },
            RoleAuthorities = [_authority]
        };
        _config = new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["main"] = _service } };
        var configuration = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        configuration.CurrentValue.Returns(_ => _config);

        _requests = new();
        _answer = () => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(/*lang=json,strict*/ "{\"isAuthenticated\":true,\"isAuthorized\":true,\"roles\":[\"Deployer\"],\"details\":{}}")
        };
        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(new RecordingHandler(this), disposeHandler: true));
        var signer = Substitute.For<IForwardedIdentitySigner>();
        signer.Sign(Arg.Any<HttpRequestMessage>(), Arg.Any<ForwardedIdentitySigningTarget>()).Returns(ForwardedIdentitySigningOutcome.NotConfigured);

        _roles = new BearerRouteRoles(clients, signer, new MemoryCache(new MemoryCacheOptions()), configuration, Substitute.For<ILogger<BearerRouteRoles>>());
    }

    /// <summary>
    /// Creates what AuthProxy vouches for about a caller of a bearer route.
    /// </summary>
    /// <param name="clientId">The client the token was issued to.</param>
    /// <param name="subject">The token's subject.</param>
    /// <returns>The forwarded identity.</returns>
    protected static BearerForwardedIdentity Caller(string? clientId = "deploy-bot", string subject = "subject-1") =>
        new(
            new ClientPrincipal
            {
                IdentityProvider = "machines",
                UserId = subject,
                UserRoles = ["anonymous", "authenticated"],
                Claims = [new ClientPrincipalClaim { Type = BearerRouteClaims.Issuer, Value = "https://issuer.example.com" }]
            },
            TenantId,
            [],
            clientId,
            ForwardAuthorizationHeader: false);

    /// <summary>
    /// Asks the authorities about a caller.
    /// </summary>
    /// <param name="identity">The caller.</param>
    /// <returns>The answer.</returns>
    protected Task<RoleAuthorityAnswer> Resolve(BearerForwardedIdentity identity) =>
        _roles.Resolve(new DefaultHttpContext(), "main", _service, identity);

    sealed class RecordingHandler(a_service_with_a_role_authority owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            owner._requests.Enqueue(request);
            return Task.FromResult(owner._answer());
        }
    }
}
