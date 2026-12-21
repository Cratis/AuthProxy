// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.for_LinkMiddleware.given;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_linking_during_an_on_behalf_session : Specification
{
    LinkRoundTripHost _host;
    string _subjectBeforeLink;
    bool _onBehalfCookieAfterChallenge;
    string? _endReasonHeader;
    string _subjectAfterChallenge;
    HttpStatusCode _linkStatus;
    bool _redirectedToProvider;

    void Establish() => _host = new();

    async Task Because()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var backchannel = new HttpClient(new LinkRoundTripHost.ProviderBackchannel());
        using var exchange = new LinkRoundTripHost.ApplicationExchange(Sessions.ActorSubject);
        await using var app = _host.CreateApplication(backchannel, exchange);
        await app.StartAsync(cancellationToken);

        var cookies = new CookieContainerHandler { InnerHandler = app.GetTestServer().CreateHandler() };
        var address = new Uri("https://proxy.test");
        using var browser = new HttpClient(cookies) { BaseAddress = address };
        using var signIn = await browser.PostAsync(LinkRoundTripHost.SignInPath, content: null, cancellationToken);
        signIn.EnsureSuccessStatusCode();
        var onBehalfRequest = new OnBehalfStartRequest(Sessions.Tenant, Sessions.Subject, Sessions.Issue);
        using var start = await browser.PostAsJsonAsync(WellKnownPaths.OnBehalfStart, onBehalfRequest, cancellationToken);
        start.EnsureSuccessStatusCode();

        _subjectBeforeLink = await browser.GetStringAsync(LinkRoundTripHost.SubjectPath, cancellationToken);
        using var challenge = await LinkRoundTripHost.ConfirmLink(browser, cancellationToken);
        _linkStatus = challenge.StatusCode;
        _redirectedToProvider = challenge.Headers.Location is not null;
        _onBehalfCookieAfterChallenge = cookies.Container.GetCookies(address)[Cookies.OnBehalf] is not null;
        _endReasonHeader = challenge.Headers.TryGetValues(Headers.OnBehalfEnded, out var reasons) ? reasons.Single() : null;
        _subjectAfterChallenge = await browser.GetStringAsync(LinkRoundTripHost.SubjectPath, cancellationToken);
    }

    [Fact] void should_have_been_acting_on_behalf_of_the_represented_user() => _subjectBeforeLink.ShouldEqual(Sessions.Subject);

    [Fact] void should_notify_the_application_of_the_end() =>
        _host.EndReason.ShouldEqual(OnBehalfSessionEndReason.IdentityFlowStarted);

    [Fact] void should_clear_the_on_behalf_cookie() => _onBehalfCookieAfterChallenge.ShouldBeFalse();

    [Fact] void should_report_why_the_session_ended() => _endReasonHeader.ShouldEqual("identity-flow-started");

    [Fact] void should_restore_the_actor() => _subjectAfterChallenge.ShouldEqual(Sessions.ActorSubject);

    [Fact] void should_refuse_the_link() => _linkStatus.ShouldEqual(HttpStatusCode.Forbidden);

    [Fact] void should_not_redirect_to_the_provider() => _redirectedToProvider.ShouldBeFalse();
}
