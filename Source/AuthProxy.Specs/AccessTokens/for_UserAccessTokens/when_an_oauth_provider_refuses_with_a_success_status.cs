// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.AccessTokens.given;

namespace Cratis.AuthProxy.AccessTokens.for_UserAccessTokens;

public class when_an_oauth_provider_refuses_with_a_success_status : given.an_oauth_user_access_tokens
{
    UserAccessTokenResult _result;
    UserTokenSession? _session;

    async Task Because()
    {
        // GitHub answers a refused refresh with 200 and an error field.
        _endpoint.Answer = () => TokenEndpoint.Json(HttpStatusCode.OK, """{"error":"bad_refresh_token","error_description":"The refresh token passed is incorrect or expired."}""");
        _result = await Get();
        _session = await _store.Get(_sessionId, CancellationToken.None);
    }

    [Fact] void should_report_the_token_as_rejected() => _result.Failure.ShouldEqual(UserAccessTokenFailure.RefreshTokenRejected);
    [Fact] void should_not_hand_out_a_token() => _result.Token.ShouldBeNull();
    [Fact] void should_keep_the_session() => _session.ShouldNotBeNull();
}
