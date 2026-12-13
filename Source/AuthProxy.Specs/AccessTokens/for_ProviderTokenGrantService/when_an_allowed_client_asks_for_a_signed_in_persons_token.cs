// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_ProviderTokenGrantService;

public class when_an_allowed_client_asks_for_a_signed_in_persons_token : given.a_grant_service
{
    ProviderTokenGrantResult _result;

    void Establish()
    {
        _store.FindBySubject(OidcProviderScheme.FromName("GitHub"), "42", Arg.Any<CancellationToken>()).Returns("session-1");
        _tokens.GetFor("session-1", Arg.Is<C.ServiceAccessToken>(_ => _.Provider == "GitHub"), Arg.Any<CancellationToken>())
            .Returns(UserAccessTokenResult.Success("user-token"));
    }

    async Task Because() => _result = await Grant();

    [Fact] void should_succeed() => _result.StatusCode.ShouldEqual(200);
    [Fact] void should_hand_out_the_token() => _result.AccessToken.ShouldEqual("user-token");
}
