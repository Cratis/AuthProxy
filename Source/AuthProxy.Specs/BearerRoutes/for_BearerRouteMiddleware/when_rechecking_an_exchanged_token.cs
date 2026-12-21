// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authorization;
using Cratis.AuthProxy.BearerRoutes.for_BearerTokenExchange.given;
using Cratis.AuthProxy.BearerRoutes.Introspection;
using Cratis.AuthProxy.BearerRoutes.TokenExchange;
using Microsoft.AspNetCore.DataProtection;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteMiddleware;

[PerFactSpecificationLifecycle]
public class when_rechecking_an_exchanged_token : Specification
{
    const string Path = "/api";
    const string Tenant = "tenant-a";
    const int ExchangeLifetime = 60;

    readonly Clock _clock = new();
    readonly ITokenExchangeClient _client = Substitute.For<ITokenExchangeClient>();
    IntrospectionVerdict _activity = IntrospectionVerdict.Unavailable;
    C.BearerRoute _route;
    BearerRouteMiddleware _middleware;
    string _exchangedToken;

    void Establish()
    {
        var configuration = for_BearerTokenExchange.when_identity_answers.Configuration();
        _exchangedToken = ExchangeRequest.Jwt(new Dictionary<string, object?>
        {
            ["iss"] = configuration.ResultIssuer,
            ["aud"] = configuration.Audience,
            ["tid"] = Tenant,
            ["idp"] = configuration.Issuers[0].Issuer,
            ["exp"] = _clock.Now.AddMinutes(5).ToUnixTimeSeconds(),
        });
        _client.Exchange(configuration, configuration.Issuers[0], Arg.Any<string>(), Tenant, Arg.Any<CancellationToken>())
            .Returns(new TokenExchangeResult(TokenExchangeVerdict.Success, _exchangedToken, ExchangeLifetime), new TokenExchangeResult(TokenExchangeVerdict.Refused));
        _route = new()
        {
            PathPrefix = Path,
            Audiences = [configuration.Audience],
            Issuers = [new() { Issuer = configuration.ResultIssuer, Introspection = new() }],
            TokenExchange = configuration,
        };
        var options = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        options.CurrentValue.Returns(new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service>
            {
                ["api"] = new() { Backend = new() { BaseUrl = "https://backend.example" }, BearerRoutes = [_route] },
            },
        });
        var resolver = Substitute.For<ITenantResolver>();
        resolver.ResolveEach(Arg.Any<HttpContext>()).Returns([new(Tenant, C.TenantSourceIdentifierResolverType.Host)]);
        var verifier = Substitute.For<ITenantVerifier>();
        verifier.VerifyAsync(Tenant, Arg.Any<string?>()).Returns(true);
        var validator = Substitute.For<IBearerTokenValidator>();
        validator.Validate(Arg.Is<HttpRequest>(_ => _.Headers.Authorization == "Bearer " + _exchangedToken), Arg.Any<ResolvedBearerRoute>(), Arg.Any<CancellationToken>())
            .Returns(call => BearerTokenValidation.Success(new ClaimsPrincipal(new ClaimsIdentity("Bearer")), Tenant) with { VerifiedClaims = [], Issuer = call.Arg<ResolvedBearerRoute>().Issuers[0] });
        var introspector = Substitute.For<IBearerTokenIntrospector>();
        introspector.Introspect(_exchangedToken, Arg.Any<BearerTokenValidation>(), Arg.Any<ResolvedBearerIssuer>(), Arg.Any<CancellationToken>()).Returns(_ => _activity);
        var policy = Substitute.For<IAccessPolicy>();
        policy.Evaluate(Arg.Any<ClaimsPrincipal>(), Arg.Any<C.AuthProxy>(), Arg.Any<string>(), Arg.Any<C.BearerRoute>()).Returns(AccessDecision.Granted);
        var forwarder = Substitute.For<IBearerRouteForwarder>();
        forwarder.Forward(Arg.Any<HttpContext>(), Arg.Any<ResolvedBearerRoute>(), Arg.Any<BearerForwardedIdentity>()).Returns(call =>
        {
            call.Arg<HttpContext>().Response.StatusCode = StatusCodes.Status204NoContent;
            return Task.CompletedTask;
        });
        _middleware = new(
            Substitute.For<RequestDelegate>(),
            options,
            validator,
            introspector,
            policy,
            verifier,
            resolver,
            forwarder,
            new(new EphemeralDataProtectionProvider()),
            Substitute.For<ILogger<BearerRouteMiddleware>>(),
            tokenExchange: new(_client, new(_clock), resolver, verifier));
    }

    [Theory]
    [InlineData(C.IntrospectionFailurePolicy.Refuse)]
    [InlineData(C.IntrospectionFailurePolicy.Accept)]
    public async Task should_refuse_the_outage_and_forward_after_recovery_without_repeating_the_exchange(C.IntrospectionFailurePolicy policy)
    {
        _route.IntrospectionUnavailable = policy;

        var duringOutage = await Send(ExchangeRequest.Jwt());
        _activity = IntrospectionVerdict.Active;
        var afterRecovery = await Send(ExchangeRequest.Jwt());

        duringOutage.ShouldEqual(StatusCodes.Status503ServiceUnavailable);
        afterRecovery.ShouldEqual(StatusCodes.Status204NoContent);
        await ShouldHaveExchanged(1);
    }

    [Fact]
    public async Task should_evict_an_exchange_when_the_issuer_reports_it_inactive()
    {
        _activity = IntrospectionVerdict.Inactive;

        var inactive = await Send(ExchangeRequest.Jwt());
        _activity = IntrospectionVerdict.Active;
        var retry = await Send(ExchangeRequest.Jwt());

        inactive.ShouldEqual(StatusCodes.Status401Unauthorized);
        retry.ShouldEqual(StatusCodes.Status401Unauthorized);
        await ShouldHaveExchanged(2);
    }

    [Fact]
    public async Task should_not_renew_the_original_expiry_during_an_outage()
    {
        _activity = IntrospectionVerdict.Active;
        (await Send(ExchangeRequest.Jwt())).ShouldEqual(StatusCodes.Status204NoContent);
        _clock.Now = _clock.Now.AddSeconds(ExchangeLifetime - 1);

        _activity = IntrospectionVerdict.Unavailable;
        var beforeExpiry = await Send(ExchangeRequest.Jwt());
        _clock.Now = _clock.Now.AddSeconds(1);
        _activity = IntrospectionVerdict.Active;
        var atExpiry = await Send(ExchangeRequest.Jwt());

        beforeExpiry.ShouldEqual(StatusCodes.Status503ServiceUnavailable);
        atExpiry.ShouldEqual(StatusCodes.Status401Unauthorized);
        await ShouldHaveExchanged(2);
    }

    [Fact]
    public async Task should_still_honor_the_availability_policy_for_a_token_that_was_not_exchanged()
    {
        _route.IntrospectionUnavailable = C.IntrospectionFailurePolicy.Accept;

        var response = await Send(_exchangedToken);

        response.ShouldEqual(StatusCodes.Status204NoContent);
        await ShouldHaveExchanged(0);
    }

    async Task<int> Send(string token)
    {
        await using var body = new MemoryStream();
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Path = Path;
        context.Request.Headers.Authorization = "Bearer " + token;
        context.RequestAborted = TestContext.Current.CancellationToken;
        context.Response.Body = body;
        await _middleware.InvokeAsync(context);
        return context.Response.StatusCode;
    }

    Task<TokenExchangeResult> ShouldHaveExchanged(int count) => _client.Received(count)
        .Exchange(Arg.Any<C.BearerTokenExchange>(), Arg.Any<C.BearerTokenExchangeIssuer>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());

    sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeSeconds(2000000000);

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
