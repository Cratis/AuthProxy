// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text.Json;
using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;

namespace Cratis.AuthProxy.for_LinkMiddleware.given;

public abstract class a_link_token_exchange : Specification
{
    protected HttpStatusCode _callbackStatus;
    protected string? _callbackLocation;
    protected JsonElement _payload;
    protected string? _sessionSubject;

    protected abstract string TokenOwner { get; }

    protected async Task ExchangeToken()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var backchannel = new HttpClient(new LinkRoundTripHost.ProviderBackchannel());
        using var exchange = new LinkRoundTripHost.ApplicationExchange(TokenOwner);
        var host = new LinkRoundTripHost(canonical: true);
        await using var app = host.CreateApplication(backchannel, exchange);
        await app.StartAsync(cancellationToken);

        var cookies = new CookieContainerHandler { InnerHandler = app.GetTestServer().CreateHandler() };
        using var browser = new HttpClient(cookies) { BaseAddress = new Uri("https://proxy.test") };
        using var signIn = await browser.PostAsync(LinkRoundTripHost.SignInPath, content: null, cancellationToken);
        signIn.EnsureSuccessStatusCode();

        using var challenge = await LinkRoundTripHost.ConfirmLink(browser, cancellationToken);
        var location = challenge.Headers.Location
            ?? throw new InvalidOperationException($"The link did not challenge the provider: {challenge.StatusCode}.");
        var state = QueryHelpers.ParseQuery(location.Query)["state"].ToString();
        var callbackUrl = QueryHelpers.AddQueryString($"/signin-{Sessions.ActorProvider}", new Dictionary<string, string?>
        {
            ["code"] = "provider-code",
            ["state"] = state,
        });
        using var callback = await browser.GetAsync(callbackUrl, cancellationToken);
        _callbackStatus = callback.StatusCode;
        _callbackLocation = callback.Headers.Location?.OriginalString;
        _payload = exchange.Payload;
        _sessionSubject = await browser.GetStringAsync(LinkRoundTripHost.SubjectPath, cancellationToken);
    }
}
