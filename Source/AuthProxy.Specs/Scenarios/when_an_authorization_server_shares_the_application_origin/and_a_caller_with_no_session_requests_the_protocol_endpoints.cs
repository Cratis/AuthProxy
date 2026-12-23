// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Scenarios.when_an_authorization_server_shares_the_application_origin;

/// <summary>
/// Scenario: an assistant or a browser with no session calls the authorization server's endpoints on the application
/// origin. The open endpoints must reach the server; the authorization endpoint must not, because the proxy has to sign
/// the person in first; and a path next to an open one must stay behind the sign-in. The test destinations do not exist,
/// so a request that reaches the forwarder surfaces as 502, which only a forwarded request can produce.
/// </summary>
/// <param name="factory">The shared application factory.</param>
public class and_a_caller_with_no_session_requests_the_protocol_endpoints(AuthProxyFactory factory) : IClassFixture<AuthProxyFactory>, IAsyncLifetime
{
    HttpResponseMessage? _token;
    HttpResponseMessage? _metadata;
    HttpResponseMessage? _discovery;
    HttpResponseMessage? _keys;
    HttpResponseMessage? _authorize;
    HttpResponseMessage? _sibling;
    HttpResponseMessage? _application;
    string? _authorizeBody;
    string? _siblingBody;
    string? _applicationBody;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        using var client = factory.CreateTestClient();
        _token = await client.PostAsync("/connect/token", new StringContent("grant_type=authorization_code"));
        _metadata = await client.GetAsync("/.well-known/oauth-authorization-server");
        _discovery = await client.GetAsync("/.well-known/openid-configuration");
        _keys = await client.GetAsync("/.well-known/jwks");
        factory.Forwarded.Clear();

        _authorize = await client.SendAsync(AuthProxyFactory.BrowserNavigation("/connect/authorize?client_id=x&response_type=code"));
        _authorizeBody = await _authorize.Content.ReadAsStringAsync();
        _sibling = await client.SendAsync(AuthProxyFactory.BrowserNavigation("/.well-known/other"));
        _siblingBody = await _sibling.Content.ReadAsStringAsync();
        _application = await client.SendAsync(AuthProxyFactory.BrowserNavigation("/dashboard"));
        _applicationBody = await _application.Content.ReadAsStringAsync();
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] public void should_forward_the_token_endpoint() => Assert.Equal(HttpStatusCode.BadGateway, _token!.StatusCode);
    [Fact] public void should_forward_the_authorization_server_metadata() => Assert.Equal(HttpStatusCode.BadGateway, _metadata!.StatusCode);
    [Fact] public void should_forward_the_discovery_document() => Assert.Equal(HttpStatusCode.BadGateway, _discovery!.StatusCode);
    [Fact] public void should_forward_the_signing_keys() => Assert.Equal(HttpStatusCode.BadGateway, _keys!.StatusCode);
    [Fact] public void should_ask_for_a_sign_in_before_the_authorization_endpoint() => Assert.Contains("Select Provider", _authorizeBody);
    [Fact] public void should_not_forward_the_authorization_request_without_a_session() => Assert.Empty(factory.Forwarded);
    [Fact] public void should_keep_a_path_next_to_an_open_one_behind_the_sign_in() => Assert.Contains("Select Provider", _siblingBody);
    [Fact] public void should_keep_the_application_behind_the_sign_in() => Assert.Contains("Select Provider", _applicationBody);
}
