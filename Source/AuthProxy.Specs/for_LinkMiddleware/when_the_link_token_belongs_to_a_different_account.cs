// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_the_link_token_belongs_to_a_different_account : given.a_link_token_exchange
{
    protected override string TokenOwner => "different-account";

    async Task Because() => await ExchangeToken();

    [Fact] void should_send_the_confirming_account_not_the_token_owner() =>
        _payload.GetProperty("confirmingAccount").GetProperty("userId").GetString().ShouldEqual(Sessions.ActorSubject);

    [Fact] void should_refuse_the_link() => _callbackStatus.ShouldEqual(HttpStatusCode.Forbidden);

    [Fact] void should_not_redirect_to_completion() => _callbackLocation.ShouldBeNull();
}
