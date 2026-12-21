// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// End-to-end scenario: the signed invitation names a landing destination that is not a safe same-site path, so
/// the flow lands exactly where it does without the claim.
/// </summary>
/// <param name="factory">The shared application factory with the landing destination claim enabled.</param>
public class and_the_invitation_names_an_unsafe_landing_destination(LandingDestinationCallbackAuthProxyFactory factory) :
    IClassFixture<LandingDestinationCallbackAuthProxyFactory>
{
    [Theory]
    [InlineData("https://evil.test/x")]
    [InlineData("//evil.test")]
    [InlineData("/invite/abc")]
    [InlineData("/.cratis/logout")]
    public async Task should_keep_the_return_url(string destination)
    {
        var token = TokenFixture.CreateToken(
            factory.InviteKeyPair.PrivateKey,
            additionalClaims:
            [
                new Claim("jti", Guid.NewGuid().ToString()),
                new Claim(CallbackAuthProxyFactory.TenantClaim, CallbackAuthProxyFactory.TenantId),
                new Claim(LandingDestinationCallbackAuthProxyFactory.LandingClaim, destination),
            ]);

        using var browser = factory.CreateBrowser();
        var signIn = await factory.SignInThroughProvider(browser, $"/invite/{token}");

        Assert.Equal($"/invite/{token}", signIn.Callback.Headers.Location?.ToString());
    }
}
