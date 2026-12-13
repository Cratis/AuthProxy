// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_ProviderTokenGrantService;

public class when_the_client_secret_is_wrong : given.a_grant_service
{
    ProviderTokenGrantResult _result;

    async Task Because() => _result = await Grant(secret: "guess");

    [Fact] void should_refuse_the_client() => _result.StatusCode.ShouldEqual(401);
    [Fact] void should_name_the_error() => _result.ErrorCode.ShouldEqual("invalid_client");
    [Fact] void should_not_look_for_a_session() => _store.DidNotReceiveWithAnyArgs().FindBySubject(default!, default!, CancellationToken.None);
}
