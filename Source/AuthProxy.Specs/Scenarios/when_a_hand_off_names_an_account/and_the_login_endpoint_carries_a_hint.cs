// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;

namespace Cratis.AuthProxy.Scenarios.when_a_hand_off_names_an_account;

/// <summary>
/// End-to-end scenario: a hand-off naming the account it expects reaches the identity provider with that account bound
/// to the challenge, and the provider's own chooser requested.
/// </summary>
/// <param name="factory">The shared application factory.</param>
public class and_the_login_endpoint_carries_a_hint(AuthProxyFactory factory) : IClassFixture<AuthProxyFactory>, IAsyncLifetime
{
    const string Hint = "person.one@example.com";

    HttpResponseMessage? _response;

    public async ValueTask InitializeAsync()
    {
        factory.Reset();
        using var client = factory.CreateTestClient();
        _response = await client.GetAsync(
            $"/.cratis/login/{AuthProxyFactory.ProviderScheme}?returnUrl=%2Fdashboard&login_hint={Uri.EscapeDataString(Hint)}&select_account=1");
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] public void should_start_the_handshake() => Assert.Equal(System.Net.HttpStatusCode.Redirect, _response!.StatusCode);

    [Fact] public void should_bind_the_named_account_to_the_challenge() =>
        Assert.Equal(Hint, factory.CapturedProperties!.Items[LoginHintChallenge.PropertyKey]);

    [Fact] public void should_bind_the_chooser_request_to_the_challenge() =>
        Assert.Equal("1", factory.CapturedProperties!.Items[LoginHintChallenge.SelectAccountPropertyKey]);

    [Fact] public void should_still_resume_at_the_requested_destination() =>
        Assert.Equal("/dashboard", factory.CapturedProperties!.RedirectUri);
}
