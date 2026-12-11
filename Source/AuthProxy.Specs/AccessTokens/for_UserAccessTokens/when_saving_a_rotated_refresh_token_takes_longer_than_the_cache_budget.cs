// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.AccessTokens.given;

namespace Cratis.AuthProxy.AccessTokens.for_UserAccessTokens;

public class when_saving_a_rotated_refresh_token_takes_longer_than_the_cache_budget : given.user_access_tokens
{
    UserAccessTokenResult _result;
    UserTokenSession? _session;

    void Establish()
    {
        _endpoint.Answer = () => TokenEndpoint.Bearer("access-token", 3600, "rotated-refresh-token");
        _cache.BeforeSet = _ =>
        {
            // Only the first write of the refresh, which saves the replacement, is slow.
            _cache.BeforeSet = null;
            _time.Advance(TimeSpan.FromSeconds(11));
            return Task.CompletedTask;
        };
    }

    async Task Because()
    {
        _result = await Get();
        _session = await _store.Get(_sessionId, CancellationToken.None);
    }

    [Fact] void should_persist_the_replacement() => _session!.RefreshToken.ShouldEqual("rotated-refresh-token");
    [Fact] void should_allow_the_refresh_to_complete() => _result.Token.ShouldEqual("access-token");
}
