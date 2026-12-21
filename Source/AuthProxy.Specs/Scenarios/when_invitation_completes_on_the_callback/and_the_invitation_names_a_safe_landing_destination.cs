// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// End-to-end scenario: the signed invitation names a safe landing destination, so the callback sends the invitee
/// there instead of the challenge's return URL, and a reopened completed link goes there too.
/// </summary>
/// <param name="factory">The shared application factory with the landing destination claim enabled.</param>
public class and_the_invitation_names_a_safe_landing_destination(LandingDestinationCallbackAuthProxyFactory factory) :
    IClassFixture<LandingDestinationCallbackAuthProxyFactory>, IAsyncLifetime
{
    const string Destination = "/projects/42?tab=team";

    CallbackAuthProxyFactory.ProviderSignIn _signIn;
    HttpResponseMessage _replay;
    int _exchangeCallsDuringFlow;

    public async ValueTask InitializeAsync()
    {
        var token = TokenFixture.CreateToken(
            factory.InviteKeyPair.PrivateKey,
            additionalClaims:
            [
                new Claim("jti", Guid.NewGuid().ToString()),
                new Claim(CallbackAuthProxyFactory.TenantClaim, CallbackAuthProxyFactory.TenantId),
                new Claim(LandingDestinationCallbackAuthProxyFactory.LandingClaim, Destination),
            ]);

        using var browser = factory.CreateBrowser();
        var exchangeCallsBefore = factory.ExchangeCallCount;
        _signIn = await factory.SignInThroughProvider(browser, $"/invite/{token}");

        using var replayRequest = new HttpRequestMessage(HttpMethod.Get, $"/invite/{token}");
        replayRequest.Headers.Add(
            "Cookie",
            string.Join("; ", _signIn.CallbackCookies.Append($"{Cookies.InviteToken}={token}")));
        _replay = await browser.SendAsync(replayRequest);
        _exchangeCallsDuringFlow = factory.ExchangeCallCount - exchangeCallsBefore;
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_redirect_to_the_landing_destination() =>
        Assert.Equal(Destination, _signIn.Callback.Headers.Location?.ToString());

    [Fact]
    public void should_establish_the_session() =>
        Assert.Contains(
            _signIn.CallbackCookies,
            cookie => cookie.StartsWith(CallbackAuthProxyFactory.SessionCookieName, StringComparison.Ordinal));

    [Fact]
    public void should_exchange_only_once() =>
        Assert.Equal(1, _exchangeCallsDuringFlow);

    [Fact]
    public void should_send_a_reopened_completed_link_to_the_landing_destination() =>
        Assert.Equal(Destination, _replay.Headers.Location?.ToString());
}
