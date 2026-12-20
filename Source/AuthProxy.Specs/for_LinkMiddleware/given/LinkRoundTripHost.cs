// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.Links;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.for_LinkMiddleware.given;

public sealed class LinkRoundTripHost
{
    public const string SignInPath = "/test/sign-in";
    public const string SubjectPath = "/test/subject";
    public const string RequestTokenPath = "/test/request-token";
    public const string LinkPath = $"{WellKnownPaths.Link}/{Sessions.ActorProvider}";
    public const string LinkedSubject = "new-provider-account";

    public bool AcknowledgeEnd { get; init; } = true;

    public OnBehalfSessionEndReason? EndReason { get; private set; }

    public OnBehalfSessionEndReason? EndReasonAtChallenge { get; private set; }

    public string? ExchangedSubject { get; private set; }

    public WebApplication CreateApplication(HttpClient backchannel)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.Sources.Clear();
        var provider = $"{C.Authentication.SectionKey}:OAuthProviders:0";
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            [$"{provider}:Name"] = Sessions.ActorProvider,
            [$"{provider}:ClientId"] = "test-client",
            [$"{provider}:ClientSecret"] = "test-secret",
            [$"{provider}:AuthorizationEndpoint"] = "https://provider.test/authorize",
            [$"{provider}:TokenEndpoint"] = "https://provider.test/token",
            [$"{provider}:UserInformationEndpoint"] = "https://provider.test/user",
            [$"{provider}:ClaimMappings:sub"] = "id",
        });
        builder.AddIngressConfiguration();
        builder.AddIngressAuthentication();
        builder.AddLinks();
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        ConfigureServices(builder.Services, backchannel);

        var app = builder.Build();
        app.UseAuthentication();
        app.UseMiddleware<LinkMiddleware>();
        app.UseMiddleware<OnBehalfMiddleware>();
        app.MapPost(SignInPath, SignIn);
        app.MapGet(SubjectPath, (HttpContext context) => context.BuildClientPrincipal()?.UserId ?? string.Empty);
        app.MapGet(RequestTokenPath, ProxyAntiforgery.IssueRequestToken);
        return app;
    }

    void ConfigureServices(IServiceCollection services, HttpClient backchannel)
    {
        var onBehalf = new OnBehalfConfiguration().Value;
        services.PostConfigure<C.AuthProxy>(options =>
        {
            options.OnBehalf = onBehalf.OnBehalf;
            options.Services = onBehalf.Services;
            foreach (var service in options.Services.Values)
            {
                service.ResolveIdentityDetails = false;
            }
        });
        services.PostConfigure<OAuthOptions>(Sessions.ActorProvider, options =>
        {
            options.Backchannel = backchannel;
            var redirect = options.Events.OnRedirectToAuthorizationEndpoint;
            options.Events.OnRedirectToAuthorizationEndpoint = context =>
            {
                EndReasonAtChallenge = EndReason;
                return redirect(context);
            };
        });

        var grants = Substitute.For<IOnBehalfGrants>();
        grants.Check(Arg.Any<OnBehalfSession>(), Arg.Any<ClientPrincipal>(), Arg.Any<CancellationToken>())
            .Returns(OnBehalfGrant.Live(DateTimeOffset.UtcNow.AddHours(1), Sessions.Represented()));
        services.AddSingleton(grants);

        var notifier = Substitute.For<IOnBehalfSessionNotifier>();
        notifier.Started(Arg.Any<OnBehalfSession>(), Arg.Any<OnBehalfGrant>(), Arg.Any<CancellationToken>()).Returns(true);
        notifier.Ended(Arg.Any<OnBehalfSession>(), Arg.Any<OnBehalfSessionEndReason>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(call =>
            {
                EndReason = call.Arg<OnBehalfSessionEndReason>();
                return AcknowledgeEnd;
            });
        services.AddSingleton(notifier);

        var exchanger = Substitute.For<ILinkSubjectExchanger>();
        exchanger.Exchange(Arg.Any<ClaimsPrincipal>(), Arg.Any<AuthenticationProperties>(), Sessions.ActorProvider)
            .Returns(call =>
            {
                ExchangedSubject = call.Arg<ClaimsPrincipal>().FindFirst("sub")?.Value;
                return LinkExchangeResult.Success;
            });
        services.AddSingleton(exchanger);
    }

    static Task SignIn(HttpContext context)
    {
        var principal = Sessions.ActorPrincipal();
        var properties = new AuthenticationProperties();
        SessionProvider.Stamp(principal, properties, Sessions.ActorProvider);
        return context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal, properties);
    }

    public sealed class ProviderBackchannel : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(request.RequestUri?.AbsolutePath switch
            {
                "/token" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        /*lang=json,strict*/ "{\"access_token\":\"test-access-token\",\"token_type\":\"Bearer\"}", Encoding.UTF8, "application/json"),
                },
                "/user" => new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { id = LinkedSubject }) },
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            });
    }
}
