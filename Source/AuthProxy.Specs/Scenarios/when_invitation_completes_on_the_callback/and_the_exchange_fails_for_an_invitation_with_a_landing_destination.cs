// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.Invites;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// End-to-end scenario: the signed invitation names a safe landing destination but the exchange answers with a
/// conflict, so the invitee is not sent to the destination.
/// </summary>
/// <param name="factory">The shared application factory with the landing destination claim enabled.</param>
public class and_the_exchange_fails_for_an_invitation_with_a_landing_destination(LandingDestinationCallbackAuthProxyFactory factory) :
    IClassFixture<LandingDestinationCallbackAuthProxyFactory>, IAsyncLifetime
{
    CallbackAuthProxyFactory.ProviderSignIn _signIn;

    public async ValueTask InitializeAsync()
    {
        factory.ExchangeStatusCode = HttpStatusCode.Conflict;
        var token = TokenFixture.CreateToken(
            factory.InviteKeyPair.PrivateKey,
            additionalClaims:
            [
                new Claim("jti", Guid.NewGuid().ToString()),
                new Claim(CallbackAuthProxyFactory.TenantClaim, CallbackAuthProxyFactory.TenantId),
                new Claim(LandingDestinationCallbackAuthProxyFactory.LandingClaim, "/projects/42"),
            ]);

        using var browser = factory.CreateBrowser();
        _signIn = await factory.SignInThroughProvider(browser, $"/invite/{token}");
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_not_redirect_to_the_landing_destination() =>
        Assert.Equal(CallbackAuthProxyFactory.SubjectAlreadyExistsUrl, _signIn.Callback.Headers.Location?.ToString());
}
