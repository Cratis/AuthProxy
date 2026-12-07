// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Claims;
using Cratis.AuthProxy.Authorization;
using Cratis.AuthProxy.BearerRoutes.Introspection;
using Cratis.AuthProxy.BearerRoutes.Organizations;
using Microsoft.AspNetCore.DataProtection;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteMiddleware;

/// <summary>
/// With organization selection configured the tenant AuthProxy forwards is the organization it chose, never the token's own
/// tenant claim, and a refusal stops the request before it is forwarded.
/// </summary>
[PerFactSpecificationLifecycle]
public class when_a_route_chooses_the_organization : Specification
{
    static readonly ClaimsPrincipal _person = new(new ClaimsIdentity([new("sub", "person-1"), new(BearerRouteClaims.Scope, "direct:mcp:read")], "test"));

    DefaultHttpContext _context;
    IBearerRouteForwarder _forwarder;
    RequestDelegate _next;
    BearerOrganizations _organizations;
    HttpResponseMessage _answer;
    BearerRouteMiddleware _middleware;

    void Establish()
    {
        _answer = Json("{\"default\":\"cratis\",\"organizations\":[{\"id\":\"cratis\",\"name\":\"Cratis\"},{\"id\":\"keldakraft\",\"name\":\"Kelda\"}]}");
        _context = new DefaultHttpContext();
        _context.Request.Scheme = "https";
        _context.Request.Method = "POST";
        _context.Request.Path = "/mcp";
        _context.Request.Headers.Authorization = "Bearer test-placeholder";
        _context.Response.Body = new MemoryStream();
        var current = new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service>
            {
                ["api"] = new()
                {
                    Backend = new() { BaseUrl = "https://backend.example.test" },
                    IdentityVerification = C.IdentityVerificationMode.BestEffort,
                    BearerRoutes = [new()
                    {
                        PathPrefix = "/mcp",
                        IntrospectionUnavailable = C.IntrospectionFailurePolicy.Accept,
                        Issuers = [new() { Issuer = "https://issuer.example.test" }],
                        Audiences = ["direct-api"],
                        ResourceMetadataUrl = "https://direct.example.test/.well-known/oauth-protected-resource/mcp",
                        Organizations = new() { Endpoint = "/api/internal/organizations" },
                    }],
                },
            },
        };
        var options = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        options.CurrentValue.Returns(current);
        var validator = Substitute.For<IBearerTokenValidator>();
        validator.Validate(_context.Request, Arg.Any<ResolvedBearerRoute>(), Arg.Any<CancellationToken>()).Returns(BearerTokenValidation.Success(_person, "realm"));
        var resolver = Substitute.For<ITenantResolver>();
        resolver.ResolveEach(_context).Returns([]);
        var policy = Substitute.For<IAccessPolicy>();
        policy.Evaluate(Arg.Any<ClaimsPrincipal>(), Arg.Any<C.AuthProxy>(), Arg.Any<string>(), Arg.Any<C.BearerRoute>()).Returns(new AccessDecision(true, string.Empty));
        var verifier = Substitute.For<ITenantVerifier>();
        verifier.VerifyAsync(Arg.Any<string>(), Arg.Any<string?>()).Returns(true);
        _forwarder = Substitute.For<IBearerRouteForwarder>();
        _next = Substitute.For<RequestDelegate>();
        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(new Stub(() => _answer)));
        _organizations = new(
            clients,
            Substitute.For<ForwardedIdentity.IForwardedIdentitySigner>(),
            new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions()),
            Substitute.For<ILogger<BearerOrganizations>>());
        _middleware = new BearerRouteMiddleware(_next, options, validator, Substitute.For<IBearerTokenIntrospector>(), policy, verifier, resolver, _forwarder, new(new EphemeralDataProtectionProvider()), Substitute.For<ILogger<BearerRouteMiddleware>>(), organizations: _organizations);
    }

    static HttpResponseMessage Json(string body) => new(System.Net.HttpStatusCode.OK) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    async Task Call(string? organization)
    {
        if (organization is not null) _context.Request.Headers["X-Organization"] = organization;
        await _middleware.InvokeAsync(_context);
    }

    [Fact]
    async Task should_forward_the_organization_the_request_names_as_the_tenant()
    {
        await Call("keldakraft");
        await _forwarder.Received(1).Forward(_context, Arg.Any<ResolvedBearerRoute>(), Arg.Is<BearerForwardedIdentity>(_ => _.TenantId == "keldakraft"));
    }

    [Fact]
    async Task should_forward_the_default_organization_when_the_request_names_none()
    {
        await Call(null);
        await _forwarder.Received(1).Forward(_context, Arg.Any<ResolvedBearerRoute>(), Arg.Is<BearerForwardedIdentity>(_ => _.TenantId == "cratis"));
    }

    [Fact]
    async Task should_refuse_an_organization_the_person_does_not_belong_to()
    {
        await Call("someone-elses");
        _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
        _context.Response.Headers.CacheControl.ToString().ShouldEqual("no-store");
        await _forwarder.DidNotReceiveWithAnyArgs().Forward(default!, default!, default);
    }

    [Fact]
    async Task should_refuse_when_the_service_cannot_say_which_organizations_the_person_belongs_to()
    {
        _answer = new(System.Net.HttpStatusCode.InternalServerError);
        await Call("keldakraft");
        _context.Response.StatusCode.ShouldEqual(StatusCodes.Status503ServiceUnavailable);
        await _forwarder.DidNotReceiveWithAnyArgs().Forward(default!, default!, default);
    }

    [Fact]
    async Task should_refuse_a_person_the_service_does_not_know()
    {
        _answer = new(System.Net.HttpStatusCode.Forbidden);
        await Call("keldakraft");
        _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
        await _forwarder.DidNotReceiveWithAnyArgs().Forward(default!, default!, default);
    }

    sealed class Stub(Func<HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(answer());
    }
}
