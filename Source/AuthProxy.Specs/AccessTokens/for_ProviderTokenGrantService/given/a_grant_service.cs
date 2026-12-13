// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.given;

namespace Cratis.AuthProxy.AccessTokens.for_ProviderTokenGrantService.given;

/// <summary>
/// A <see cref="ProviderTokenGrantService"/> with one allow-listed client and one GitHub provider that keeps tokens.
/// </summary>
public class a_grant_service : Specification
{
    protected IUserTokenStore _store;
    protected IUserAccessTokens _tokens;
    protected C.AuthProxy _configuration;
    protected C.Authentication _authentication;
    protected ProviderTokenGrantService _service;

    void Establish()
    {
        _store = Substitute.For<IUserTokenStore>();
        _tokens = Substitute.For<IUserAccessTokens>();
        _configuration = new C.AuthProxy
        {
            ProviderTokenGrants = new C.ProviderTokenGrants
            {
                Clients = [new C.ProviderTokenClient { ClientId = "direct", ClientSecret = "direct-secret", Providers = ["GitHub"] }]
            }
        };
        _authentication = new C.Authentication
        {
            OAuthProviders =
            [
                new C.OAuthProvider { Name = "GitHub", KeepTokens = true },
                new C.OAuthProvider { Name = "Other", KeepTokens = false }
            ]
        };

        var configuration = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        configuration.CurrentValue.Returns(_ => _configuration);
        var authentication = Substitute.For<IOptionsMonitor<C.Authentication>>();
        authentication.CurrentValue.Returns(_ => _authentication);
        _service = new(configuration, authentication, _store, _tokens, new RecordingLogger<ProviderTokenGrantService>());
    }

    protected Task<ProviderTokenGrantResult> Grant(string secret = "direct-secret", string provider = "GitHub", string subject = "42") =>
        _service.Grant("direct", secret, provider, subject, CancellationToken.None);
}
