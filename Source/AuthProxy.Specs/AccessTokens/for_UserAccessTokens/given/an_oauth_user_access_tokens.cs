// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.AccessTokens.given;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.given;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;

namespace Cratis.AuthProxy.AccessTokens.for_UserAccessTokens.given;

/// <summary>
/// <see cref="UserAccessTokens"/> over a real token store, a stand-in token endpoint and one OAuth 2.0 provider
/// (GitHub's shape) that keeps tokens.
/// </summary>
public class an_oauth_user_access_tokens : a_user_token_store
{
    protected const string TokenEndpointUrl = "https://github.example.com/login/oauth/access_token";

    protected TokenEndpoint _endpoint;
    protected C.OAuthProvider _provider;
    protected UserAccessTokens _tokens;
    protected string _scheme;
    protected string _sessionId;

    async Task Establish()
    {
        _endpoint = new TokenEndpoint();
        _provider = new()
        {
            Name = "GitHub",
            TokenEndpoint = TokenEndpointUrl,
            ClientId = "app-client-id",
            ClientSecret = "app-client-secret",
            KeepTokens = true,
        };
        _scheme = OidcProviderScheme.FromName(_provider.Name);

        var authentication = Substitute.For<IOptionsMonitor<C.Authentication>>();
        authentication.CurrentValue.Returns(_ => new C.Authentication { OAuthProviders = [_provider] });
        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(UserAccessTokens.HttpClientName).Returns(_ => new HttpClient(_endpoint, disposeHandler: false));
        var configuration = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        configuration.CurrentValue.Returns(new C.AuthProxy());

        _tokens = new(
            _store,
            Substitute.For<IOptionsMonitor<OpenIdConnectOptions>>(),
            authentication,
            configuration,
            Substitute.For<IOidcClientAssertions>(),
            httpClientFactory,
            _time,
            new RecordingLogger<UserAccessTokens>());
        _sessionId = await _store.Create(new(_scheme, "refresh-token") { Subject = "42" }, CancellationToken.None);
    }

    protected Task<UserAccessTokenResult> Get() => _tokens.GetFor(_sessionId, new C.ServiceAccessToken { Provider = _provider.Name }, CancellationToken.None);
}
