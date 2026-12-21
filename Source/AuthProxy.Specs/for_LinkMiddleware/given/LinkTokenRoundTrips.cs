// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;

namespace Cratis.AuthProxy.for_LinkMiddleware.given;

/// <summary>
/// Shares the real link callback pipeline across token lifecycle scenarios.
/// </summary>
public sealed class LinkTokenRoundTrips : IAsyncLifetime
{
    readonly HttpClient _backchannel = new(new LinkRoundTripHost.ProviderBackchannel());
    readonly LinkRoundTripHost.ApplicationExchange _exchange = new(Sessions.ActorSubject);
    WebApplication? _app;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        _app = new LinkRoundTripHost(canonical: true).CreateApplication(_backchannel, _exchange);
        await _app.StartAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Creates a browser with an independent cookie jar for a fresh flow.
    /// </summary>
    /// <returns>The browser client.</returns>
    public HttpClient CreateBrowser() =>
        new(new CookieContainerHandler { InnerHandler = _app!.GetTestServer().CreateHandler() }) { BaseAddress = new Uri("https://proxy.test") };

    /// <summary>
    /// Issues a distinct link token for the current scenario.
    /// </summary>
    /// <param name="expiresAt">The token expiry, or no expiry if omitted.</param>
    /// <param name="concurrent">Whether to synchronize the two callbacks at the exchange boundary.</param>
    /// <returns>The newly issued token.</returns>
    public string IssueToken(DateTimeOffset? expiresAt = null, bool concurrent = false) => _exchange.IssueToken(expiresAt, concurrent);

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }
        _exchange.Dispose();
        _backchannel.Dispose();
    }
}
