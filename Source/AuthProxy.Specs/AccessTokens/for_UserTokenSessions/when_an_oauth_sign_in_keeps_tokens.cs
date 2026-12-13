// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_UserTokenSessions;

public class when_an_oauth_sign_in_keeps_tokens : given.an_oauth_sign_in_creating_its_ticket
{
    void Because() => UserTokenSessions.Capture(_context, _provider);

    [Fact] void should_hold_a_pending_session() => Pending.ShouldNotBeNull();
    [Fact] void should_hold_the_refresh_token() => Pending!.RefreshToken.ShouldEqual("refresh-token");
    [Fact] void should_name_the_provider_scheme() => Pending!.Scheme.ShouldEqual("github");
    [Fact] void should_hold_the_subject() => Pending!.Subject.ShouldEqual("42");
}
