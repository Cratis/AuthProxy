// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// End-to-end scenario: the landing destination claim is enabled but the invitation does not carry it, so the
/// flow continues toward the challenge's own return URL.
/// </summary>
/// <param name="factory">The shared application factory with the landing destination claim enabled.</param>
public class and_the_invitation_has_no_landing_destination(LandingDestinationCallbackAuthProxyFactory factory) :
    IClassFixture<LandingDestinationCallbackAuthProxyFactory>, IAsyncLifetime
{
    string _token;
    CallbackAuthProxyFactory.ProviderSignIn _signIn;

    public async ValueTask InitializeAsync()
    {
        _token = TokenFixture.CreateToken(
            factory.InviteKeyPair.PrivateKey,
            additionalClaims:
            [
                new Claim("jti", Guid.NewGuid().ToString()),
                new Claim(CallbackAuthProxyFactory.TenantClaim, CallbackAuthProxyFactory.TenantId),
            ]);

        using var browser = factory.CreateBrowser();
        _signIn = await factory.SignInThroughProvider(browser, $"/invite/{_token}");
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_preserve_the_return_url() =>
        Assert.Equal($"/invite/{_token}", _signIn.Callback.Headers.Location?.ToString());
}
