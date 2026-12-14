// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// End-to-end OIDC scenario: a person who is already signed in opens the invitation link, so their identity is
/// resolved - with no invitation - before the invitation completes on the provider callback. The callback must
/// retire what was remembered, or the Lobby's first requests are answered from it and the person is told the
/// invitation is no longer pending.
/// </summary>
/// <param name="factory">The shared OIDC application factory.</param>
public class and_the_identity_was_remembered_before_the_invitation_completed(OidcCallbackAuthProxyFactory factory) : IClassFixture<OidcCallbackAuthProxyFactory>, IAsyncLifetime
{
    OidcCallbackAuthProxyFactory.ProviderSignIn _signIn;

    public async ValueTask InitializeAsync()
    {
        factory.RequireVerifiedEmail = false;
        factory.Reset();

        var token = TokenFixture.CreateToken(
            factory.InviteKeyPair.PrivateKey,
            additionalClaims:
            [
                new Claim("jti", Guid.NewGuid().ToString()),
                new Claim(OidcCallbackAuthProxyFactory.TenantClaim, OidcCallbackAuthProxyFactory.TenantId),
                new Claim("email", OidcCallbackAuthProxyFactory.DefaultEmail),
            ]);

        using var browser = factory.CreateBrowser();

        // What the earlier resolution left in the browser, presented on the callback.
        _signIn = await factory.SignInThroughProvider(browser, $"/invite/{token}", $"{Cookies.IdentityAuthorization}=remembered; {Cookies.Identity}=remembered");
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] void should_expire_the_sealed_authorization_on_the_callback() => Assert.Contains($"{Cookies.IdentityAuthorization}=;", string.Join('\n', _signIn.Callback.Headers.GetValues("Set-Cookie")), StringComparison.Ordinal);
    [Fact] void should_expire_the_readable_identity_on_the_callback() => Assert.Contains($"{Cookies.Identity}=;", string.Join('\n', _signIn.Callback.Headers.GetValues("Set-Cookie")), StringComparison.Ordinal);
}
