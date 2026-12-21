// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text;
using System.Text.Json;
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

public sealed class LinkRoundTripHost(bool canonical = false)
{
    public const string SignInPath = "/test/sign-in";
    public const string SubjectPath = "/test/subject";
    public const string RequestTokenPath = "/test/request-token";
    public const string LinkPath = $"{WellKnownPaths.Link}/{Sessions.ActorProvider}";
    public const string LinkedSubject = "new-provider-account";
    public const string ProviderKey = "stable-github";
    public const string Issuer = "https://provider.test";
    public const string LinkToken = "link-capability";

    public OnBehalfSessionEndReason? EndReason { get; private set; }

    public WebApplication CreateApplication(HttpClient backchannel, HttpMessageHandler exchange)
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
            [$"{C.AuthProxy.SectionKey}:Link:ExchangeUrl"] = "https://application.test/exchange",
        });
        if (canonical)
        {
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{provider}:CanonicalIdentity:ProviderKey"] = ProviderKey,
                [$"{provider}:CanonicalIdentity:Issuer"] = Issuer,
                [$"{provider}:CanonicalIdentity:SubjectClaimType"] = "sub",
            });
        }

        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(exchange, disposeHandler: false));
        builder.Services.AddSingleton(clients);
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

    public static async Task<HttpResponseMessage> ConfirmLink(HttpClient browser, CancellationToken cancellationToken)
    {
        var requestToken = await browser.GetStringAsync(RequestTokenPath, cancellationToken);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = LinkToken,
            [ProxyAntiforgery.FormFieldName] = requestToken,
        });
        return await browser.PostAsync(LinkPath, form, cancellationToken);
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
        services.PostConfigure<OAuthOptions>(Sessions.ActorProvider, options => options.Backchannel = backchannel);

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
                return true;
            });
        services.AddSingleton(notifier);
    }

    static Task SignIn(HttpContext context)
    {
        var resolution = context.RequestServices.GetRequiredService<ICanonicalIdentityResolver>()
            .Resolve(Sessions.ActorPrincipal(), Sessions.ActorProvider, isFreshAuthentication: true);
        var principal = resolution.Principal ?? throw new InvalidOperationException("Could not resolve the session identity.");
        var properties = new AuthenticationProperties();
        SessionProvider.Stamp(principal, properties, Sessions.ActorProvider);
        if (resolution.IsConfigured)
        {
            var services = context.RequestServices;
            var provider = services.GetRequiredService<IOptionsMonitor<C.Authentication>>().CurrentValue.OAuthProviders.Single();
            var options = services.GetRequiredService<IOptionsMonitor<OAuthOptions>>().Get(Sessions.ActorProvider);
            properties.Items[Cratis.AuthProxy.Authentication.AuthenticationServiceCollectionExtensions.AuthenticationSchemeStateKey] = Sessions.ActorProvider;
            properties.Items[CanonicalSessionRegistrationFingerprint.StateKey] =
                CanonicalSessionRegistrationFingerprint.Create(Sessions.ActorProvider, provider, options);
        }

        return context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal, properties);
    }

    public sealed class ApplicationExchange(string tokenOwner) : HttpMessageHandler
    {
        public JsonElement Payload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Payload = await request.Content!.ReadFromJsonAsync<JsonElement>(cancellationToken);
            var isOwner = request.Headers.Authorization?.Parameter == LinkToken
                && Payload.TryGetProperty("version", out var version) && version.GetInt32() == 2
                && Payload.TryGetProperty("confirmingAccount", out var account)
                && account.GetProperty("providerKey").GetString() == ProviderKey
                && account.GetProperty("issuer").GetString() == Issuer
                && account.GetProperty("userId").GetString() == tokenOwner;
            return new HttpResponseMessage(isOwner ? HttpStatusCode.NoContent : HttpStatusCode.Forbidden);
        }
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
