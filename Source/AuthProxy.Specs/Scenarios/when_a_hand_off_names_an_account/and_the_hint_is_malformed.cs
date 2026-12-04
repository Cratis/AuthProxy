// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Scenarios.when_a_hand_off_names_an_account;

/// <summary>
/// End-to-end scenario: a hand-off whose hint cannot be forwarded is refused outright. Starting the handshake without
/// it would complete as whichever account the provider defaults to, and nobody would be told.
/// </summary>
/// <param name="factory">The shared application factory.</param>
public class and_the_hint_is_malformed(AuthProxyFactory factory) : IClassFixture<AuthProxyFactory>, IAsyncLifetime
{
    HttpResponseMessage? _response;

    public async ValueTask InitializeAsync()
    {
        factory.Reset();
        using var client = factory.CreateTestClient();
        _response = await client.GetAsync(
            $"/.cratis/login/{AuthProxyFactory.ProviderScheme}?returnUrl=%2Fdashboard&login_hint={Uri.EscapeDataString("person@example.com\r\nX-Injected: 1")}");
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] public void should_refuse_the_request() => Assert.Equal(System.Net.HttpStatusCode.BadRequest, _response!.StatusCode);

    [Fact] public void should_start_no_handshake() => Assert.False(factory.Challenged);
}
