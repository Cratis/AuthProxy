// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// End-to-end OIDC scenario for the default: the invitation names one address, the account that signs in has
/// another, and the invitation still completes - the capability is the recipient authority. The signed
/// attestation identifies the provider account and carries no email evidence, because none was asked for.
/// </summary>
/// <param name="factory">The shared OIDC application factory.</param>
public class and_the_oidc_provider_supplies_a_different_email_and_binding_is_not_required(OidcCallbackAuthProxyFactory factory) : IClassFixture<OidcCallbackAuthProxyFactory>, IAsyncLifetime
{
    OidcCallbackAuthProxyFactory.ProviderSignIn _signIn;
    IReadOnlyDictionary<string, string> _attestedFacts;

    public async ValueTask InitializeAsync()
    {
        factory.RequireVerifiedEmail = false;
        factory.Reset();
        factory.IdentityClaims = new Dictionary<string, string>
        {
            ["email"] = "someone-else@example.com",
            ["email_verified"] = "true",
            ["acr"] = OidcCallbackAuthProxyFactory.DefaultAssurance,
        };

        var token = TokenFixture.CreateToken(
            factory.InviteKeyPair.PrivateKey,
            additionalClaims:
            [
                new Claim("jti", Guid.NewGuid().ToString()),
                new Claim(OidcCallbackAuthProxyFactory.TenantClaim, OidcCallbackAuthProxyFactory.TenantId),
                new Claim("email", OidcCallbackAuthProxyFactory.DefaultEmail),
            ]);

        using var browser = factory.CreateBrowser();
        _signIn = await factory.SignInThroughProvider(browser, $"/invite/{token}");
        _attestedFacts = await factory.ValidateAttestation(factory.ExchangeCalls.Single().Bearer);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] void should_call_the_completion_endpoint_exactly_once() => Assert.Equal(1, factory.ExchangeCallCount);
    [Fact] void should_redirect_the_callback_to_the_lobby() => Assert.StartsWith(OidcCallbackAuthProxyFactory.LobbyUrl, _signIn.Callback.Headers.Location?.ToString(), StringComparison.Ordinal);
    [Fact] void should_attest_the_provider_subject() => Assert.Equal(OidcCallbackAuthProxyFactory.DefaultSubject, _attestedFacts[InvitationAttestationClaims.ProviderSubject]);
    [Fact] void should_not_attest_an_email() => Assert.False(_attestedFacts.ContainsKey(InvitationAttestationClaims.Email));
    [Fact] void should_not_attest_email_verification() => Assert.False(_attestedFacts.ContainsKey(InvitationAttestationClaims.EmailVerified));
}
