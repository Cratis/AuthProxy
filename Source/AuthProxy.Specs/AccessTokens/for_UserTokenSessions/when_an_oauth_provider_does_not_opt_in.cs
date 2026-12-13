// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_UserTokenSessions;

public class when_an_oauth_provider_does_not_opt_in : given.an_oauth_sign_in_creating_its_ticket
{
    void Because()
    {
        _provider.KeepTokens = false;
        UserTokenSessions.Capture(_context, _provider);
    }

    [Fact] void should_hold_nothing() => Pending.ShouldBeNull();
}
