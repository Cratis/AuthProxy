// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_ProviderTokenGrantService;

public class when_the_providers_refresh_is_rejected : given.a_grant_service
{
    ProviderTokenGrantResult _result;
    ProviderTokenGrantResult _unavailable;

    void Establish()
    {
        _store.FindBySubject(default!, default!, CancellationToken.None).ReturnsForAnyArgs("session-1");
        _tokens.GetFor(default!, default!, CancellationToken.None).ReturnsForAnyArgs(
            UserAccessTokenResult.Failed(UserAccessTokenFailure.RefreshTokenRejected),
            UserAccessTokenResult.Failed(UserAccessTokenFailure.ProviderUnavailable));
    }

    async Task Because()
    {
        _result = await Grant();
        _unavailable = await Grant();
    }

    [Fact] void should_answer_that_the_token_is_gone() => _result.StatusCode.ShouldEqual(410);
    [Fact] void should_name_the_rejection() => _result.ErrorCode.ShouldEqual("token_rejected");
    [Fact] void should_answer_unavailable_when_the_provider_cannot_be_reached() => _unavailable.StatusCode.ShouldEqual(503);
}
