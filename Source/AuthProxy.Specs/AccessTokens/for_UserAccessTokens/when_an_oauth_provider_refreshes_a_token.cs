// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.AccessTokens.given;

namespace Cratis.AuthProxy.AccessTokens.for_UserAccessTokens;

public class when_an_oauth_provider_refreshes_a_token : given.an_oauth_user_access_tokens
{
    UserAccessTokenResult _result;
    UserTokenSession? _session;

    async Task Because()
    {
        _endpoint.Answer = () => TokenEndpoint.Bearer("user-token", 28800, "rotated-refresh-token");
        _result = await Get();
        _session = await _store.Get(_sessionId, CancellationToken.None);
    }

    [Fact] void should_obtain_the_token() => _result.Token.ShouldEqual("user-token");
    [Fact] void should_redeem_the_refresh_token() => _endpoint.Received[0]["refresh_token"].ShouldEqual("refresh-token");
    [Fact] void should_ask_for_the_refresh_grant() => _endpoint.Received[0]["grant_type"].ShouldEqual("refresh_token");
    [Fact] void should_authenticate_with_the_client_id() => _endpoint.Received[0]["client_id"].ShouldEqual("app-client-id");
    [Fact] void should_authenticate_with_the_client_secret() => _endpoint.Received[0]["client_secret"].ShouldEqual("app-client-secret");
    [Fact] void should_keep_the_rotated_refresh_token() => _session!.RefreshToken.ShouldEqual("rotated-refresh-token");
    [Fact] void should_keep_the_subject() => _session!.Subject.ShouldEqual("42");
}
