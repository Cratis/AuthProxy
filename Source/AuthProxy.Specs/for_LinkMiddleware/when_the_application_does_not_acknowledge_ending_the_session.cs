// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.for_LinkMiddleware.given;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_the_application_does_not_acknowledge_ending_the_session : Specification
{
    HttpStatusCode _firstStatus;
    HttpStatusCode _retryStatus;
    bool _cookieRetained;

    async Task Because()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = new LinkRoundTripHost { AcknowledgeEnd = false };
        using var backchannel = new HttpClient(new LinkRoundTripHost.ProviderBackchannel());
        using var exchange = new LinkRoundTripHost.ApplicationExchange(Sessions.ActorSubject);
        await using var app = host.CreateApplication(backchannel, exchange);
        await app.StartAsync(ct);

        var cookies = new CookieContainerHandler { InnerHandler = app.GetTestServer().CreateHandler() };
        var address = new Uri("https://proxy.test");
        using var browser = new HttpClient(cookies) { BaseAddress = address };
        using var signIn = await browser.PostAsync(LinkRoundTripHost.SignInPath, content: null, ct);
        signIn.EnsureSuccessStatusCode();
        using var start = await browser.PostAsJsonAsync(WellKnownPaths.OnBehalfStart, new OnBehalfStartRequest(Sessions.Tenant, Sessions.Subject, Sessions.Issue), ct);
        start.EnsureSuccessStatusCode();
        var requestToken = await browser.GetStringAsync(LinkRoundTripHost.RequestTokenPath, ct);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = "link-capability",
            [ProxyAntiforgery.FormFieldName] = requestToken,
        });
        using var first = await browser.PostAsync(LinkRoundTripHost.LinkPath, form, ct);
        _firstStatus = first.StatusCode;
        _cookieRetained = cookies.Container.GetCookies(address)[Cookies.OnBehalf] is not null;
        using var retry = await browser.PostAsync(LinkRoundTripHost.LinkPath, form, ct);
        _retryStatus = retry.StatusCode;
    }

    [Fact] void should_refuse_to_link() => _firstStatus.ShouldEqual(HttpStatusCode.BadGateway);
    [Fact] void should_keep_the_on_behalf_cookie() => _cookieRetained.ShouldBeTrue();
    [Fact] void should_also_refuse_the_retry() => _retryStatus.ShouldEqual(HttpStatusCode.BadGateway);
}
