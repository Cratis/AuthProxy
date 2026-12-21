// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Collections.Concurrent;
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
using Microsoft.AspNetCore.WebUtilities;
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

    public bool AcknowledgeEnd { get; init; } = true;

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

    /// <summary>
    /// Confirms the default link token in the browser's current signed-in session.
    /// </summary>
    /// <param name="browser">The browser that carries the authenticated session.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The response to the confirmation request.</returns>
    public static Task<HttpResponseMessage> ConfirmLink(HttpClient browser, CancellationToken cancellationToken) =>
        ConfirmLink(browser, LinkToken, cancellationToken);

    /// <summary>
    /// Starts a fresh link challenge and builds its provider callback using the returned state.
    /// </summary>
    /// <param name="browser">The browser that carries the authenticated session and challenge cookies.</param>
    /// <param name="linkToken">The token issued for this flow.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The callback path to request with the same browser.</returns>
    /// <exception cref="InvalidOperationException">The link confirmation did not challenge the provider.</exception>
    public static async Task<string> BeginLinkCallback(HttpClient browser, string linkToken, CancellationToken cancellationToken)
    {
        using var challenge = await ConfirmLink(browser, linkToken, cancellationToken);
        var location = challenge.Headers.Location
            ?? throw new InvalidOperationException($"The link did not challenge the provider: {challenge.StatusCode}.");
        var state = QueryHelpers.ParseQuery(location.Query)["state"].ToString();
        return QueryHelpers.AddQueryString($"/signin-{Sessions.ActorProvider}", new Dictionary<string, string?>
        {
            ["code"] = "provider-code",
            ["state"] = state,
        });
    }

    static async Task<HttpResponseMessage> ConfirmLink(HttpClient browser, string linkToken, CancellationToken cancellationToken)
    {
        var requestToken = await browser.GetStringAsync(RequestTokenPath, cancellationToken);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = linkToken,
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
                return AcknowledgeEnd;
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

    /// <summary>
    /// Stands in for the application's one-time link-token receiver.
    /// </summary>
    /// <param name="tokenOwner">The account allowed to consume the link tokens.</param>
    public sealed class ApplicationExchange(string tokenOwner) : HttpMessageHandler
    {
        readonly ConcurrentDictionary<string, TokenState> _tokens = new(
            [new KeyValuePair<string, TokenState>(LinkToken, new(null, false))],
            StringComparer.Ordinal);

        /// <summary>
        /// Gets the exchange payload for the default token after the callback completes.
        /// </summary>
        public JsonElement Payload { get; private set; }

        /// <summary>
        /// Issues a distinct token for an independent set of link flows.
        /// </summary>
        /// <param name="expiresAt">The token expiry, or no expiry if omitted.</param>
        /// <param name="concurrent">Whether both callbacks must arrive before either tries to consume the token.</param>
        /// <returns>The newly issued token.</returns>
        public string IssueToken(DateTimeOffset? expiresAt = null, bool concurrent = false)
        {
            var token = Guid.NewGuid().ToString("N");
            _tokens[token] = new TokenState(expiresAt, concurrent);
            return token;
        }

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var payload = await request.Content!.ReadFromJsonAsync<JsonElement>(cancellationToken);
            var token = request.Headers.Authorization?.Parameter;
            if (token == LinkToken)
            {
                Payload = payload;
            }

            if (token is null || !_tokens.TryGetValue(token, out var state) || !IsConfirmingAccount(payload))
            {
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }

            await state.WaitForConcurrentExchange(cancellationToken);
            var consumed = state.ExpiresAt > DateTimeOffset.UtcNow && _tokens.TryRemove(token, out _);
            return new HttpResponseMessage(consumed ? HttpStatusCode.NoContent : HttpStatusCode.Forbidden);
        }

        bool IsConfirmingAccount(JsonElement payload) =>
            payload.TryGetProperty("version", out var version) && version.GetInt32() == 2
            && payload.TryGetProperty("confirmingAccount", out var account)
            && account.GetProperty("providerKey").GetString() == ProviderKey
            && account.GetProperty("issuer").GetString() == Issuer
            && account.GetProperty("userId").GetString() == tokenOwner;

        sealed class TokenState(DateTimeOffset? expiresAt, bool concurrent)
        {
            readonly TaskCompletionSource _bothArrived = new(TaskCreationOptions.RunContinuationsAsynchronously);
            int _arrivals;

            public DateTimeOffset ExpiresAt { get; } = expiresAt ?? DateTimeOffset.MaxValue;

            public Task WaitForConcurrentExchange(CancellationToken cancellationToken)
            {
                if (!concurrent)
                {
                    return Task.CompletedTask;
                }
                if (Interlocked.Increment(ref _arrivals) == 2)
                {
                    _bothArrived.SetResult();
                }
                return _bothArrived.Task.WaitAsync(TimeSpan.FromSeconds(30), TimeProvider.System, cancellationToken);
            }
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
