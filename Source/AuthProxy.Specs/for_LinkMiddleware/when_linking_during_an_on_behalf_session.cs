// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net.Http.Json;
using Cratis.AuthProxy.for_LinkMiddleware.given;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_linking_during_an_on_behalf_session : Specification
{
    LinkRoundTripHost _host;
    string _subjectBeforeLink;
    bool _onBehalfCookieAfterChallenge;
    string? _endReasonHeader;
    string _subjectAfterChallenge;
    string _subjectAfterCallback;
    string? _completionUrl;

    void Establish() => _host = new();

    async Task Because()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var backchannel = new HttpClient(new LinkRoundTripHost.ProviderBackchannel());
        await using var app = _host.CreateApplication(backchannel);
        await app.StartAsync(cancellationToken);

        var cookies = new CookieContainerHandler { InnerHandler = app.GetTestServer().CreateHandler() };
        var address = new Uri("https://proxy.test");
        using var browser = new HttpClient(cookies) { BaseAddress = address };
        using var signIn = await browser.PostAsync(LinkRoundTripHost.SignInPath, content: null, cancellationToken);
        signIn.EnsureSuccessStatusCode();
        var onBehalfRequest = new OnBehalfStartRequest(Sessions.Tenant, Sessions.Subject, Sessions.Issue);
        using var start = await browser.PostAsJsonAsync(WellKnownPaths.OnBehalfStart, onBehalfRequest, cancellationToken);
        start.EnsureSuccessStatusCode();

        var requestToken = await browser.GetStringAsync(LinkRoundTripHost.RequestTokenPath, cancellationToken);
        _subjectBeforeLink = await browser.GetStringAsync(LinkRoundTripHost.SubjectPath, cancellationToken);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = "link-capability",
            [ProxyAntiforgery.FormFieldName] = requestToken,
        });
        using var challenge = await browser.PostAsync(LinkRoundTripHost.LinkPath, form, cancellationToken);
        _onBehalfCookieAfterChallenge = cookies.Container.GetCookies(address)[Cookies.OnBehalf] is not null;
        _endReasonHeader = challenge.Headers.TryGetValues(Headers.OnBehalfEnded, out var reasons) ? reasons.Single() : null;
        _subjectAfterChallenge = await browser.GetStringAsync(LinkRoundTripHost.SubjectPath, cancellationToken);

        var location = challenge.Headers.Location ?? throw new InvalidOperationException("The link did not challenge the provider.");
        var state = QueryHelpers.ParseQuery(location.Query)["state"].ToString();
        var callbackUrl = QueryHelpers.AddQueryString($"/signin-{Sessions.ActorProvider}", new Dictionary<string, string?>
        {
            ["code"] = "provider-code",
            ["state"] = state,
        });
        using var callback = await browser.GetAsync(callbackUrl, cancellationToken);
        _completionUrl = callback.Headers.Location?.OriginalString;
        _subjectAfterCallback = await browser.GetStringAsync(LinkRoundTripHost.SubjectPath, cancellationToken);
    }

    [Fact] void should_have_been_acting_on_behalf_of_the_represented_user() => _subjectBeforeLink.ShouldEqual(Sessions.Subject);

    [Fact] void should_notify_the_application_of_the_end_before_challenging() =>
        _host.EndReasonAtChallenge.ShouldEqual(OnBehalfSessionEndReason.IdentityFlowStarted);

    [Fact] void should_clear_the_on_behalf_cookie_in_the_challenge_response() => _onBehalfCookieAfterChallenge.ShouldBeFalse();

    [Fact] void should_report_why_the_session_ended() => _endReasonHeader.ShouldEqual("identity-flow-started");

    [Fact] void should_restore_the_actor_before_the_callback() => _subjectAfterChallenge.ShouldEqual(Sessions.ActorSubject);

    [Fact] void should_exchange_the_providers_subject() => _host.ExchangedSubject.ShouldEqual(LinkRoundTripHost.LinkedSubject);

    [Fact] void should_complete_the_link() => _completionUrl.ShouldEqual(WellKnownPaths.LinkComplete);

    [Fact] void should_keep_the_actors_own_session_after_the_callback() => _subjectAfterCallback.ShouldEqual(Sessions.ActorSubject);
}
