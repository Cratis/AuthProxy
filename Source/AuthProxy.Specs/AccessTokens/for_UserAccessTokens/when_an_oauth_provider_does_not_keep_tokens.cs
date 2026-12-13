// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_UserAccessTokens;

public class when_an_oauth_provider_does_not_keep_tokens : given.an_oauth_user_access_tokens
{
    UserAccessTokenResult _result;

    async Task Because()
    {
        _provider.KeepTokens = false;
        _result = await Get();
    }

    [Fact] void should_not_obtain_a_token() => _result.Failure.ShouldEqual(UserAccessTokenFailure.ProviderUnavailable);
    [Fact] void should_not_call_the_provider() => _endpoint.Received.Count.ShouldEqual(0);
}
