// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_the_link_token_belongs_to_the_confirming_account : given.a_link_token_exchange
{
    protected override string TokenOwner => Sessions.ActorSubject;

    async Task Because() => await ExchangeToken();

    [Fact] void should_send_the_versioned_confirming_account()
    {
        var account = _payload.GetProperty("confirmingAccount");
        (_payload.GetProperty("version").GetInt32(),
         account.GetProperty("identityProvider").GetString(),
         account.GetProperty("providerKey").GetString(),
         account.GetProperty("issuer").GetString(),
         account.GetProperty("userId").GetString()).ShouldEqual(
            (2, "stable-github", "stable-github", "https://provider.test", Sessions.ActorSubject));
    }

    [Fact] void should_still_send_the_new_login_as_the_subject() =>
        _payload.GetProperty("subject").GetString().ShouldEqual("new-provider-account");

    [Fact] void should_complete_the_link() => _callbackLocation.ShouldEqual(WellKnownPaths.LinkComplete);

    [Fact] void should_keep_the_confirming_account_signed_in() => _sessionSubject.ShouldEqual(Sessions.ActorSubject);
}
