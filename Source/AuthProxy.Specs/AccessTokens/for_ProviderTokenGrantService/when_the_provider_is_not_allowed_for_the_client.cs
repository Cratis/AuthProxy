// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_ProviderTokenGrantService;

public class when_the_provider_is_not_allowed_for_the_client : given.a_grant_service
{
    ProviderTokenGrantResult _result;
    ProviderTokenGrantResult _unknown;
    ProviderTokenGrantResult _keepsNoTokens;

    async Task Because()
    {
        _configuration.ProviderTokenGrants!.Clients[0].Providers = ["Other"];
        _result = await Grant();
        _keepsNoTokens = await Grant(provider: "Other");
        _unknown = await Grant(provider: "Nowhere");
    }

    [Fact] void should_deny_a_provider_the_client_is_not_listed_for() => _result.StatusCode.ShouldEqual(403);
    [Fact] void should_deny_a_provider_that_keeps_no_tokens() => _keepsNoTokens.StatusCode.ShouldEqual(403);
    [Fact] void should_deny_an_unknown_provider() => _unknown.StatusCode.ShouldEqual(403);
    [Fact] void should_not_ask_for_a_token() => _tokens.DidNotReceiveWithAnyArgs().GetFor(default!, default!, CancellationToken.None);
}
