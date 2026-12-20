// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_starting;

public class and_the_session_store_is_unavailable : an_unavailable_end_store
{
    OnBehalfStartResult _result;

    async Task Because() => _result = await _sessions.Start(_context, new(Sessions.Tenant, Sessions.Subject, Sessions.Issue));

    [Fact] void should_refuse_the_start() => _result.Status.ShouldEqual(OnBehalfStartStatus.Unavailable);
    [Fact] void should_not_write_a_cookie() => SetCookie.ShouldEqual(string.Empty);
    [Fact] async Task should_not_check_the_grant() => await _grants.DidNotReceive().Check(Arg.Any<OnBehalfSession>(), Arg.Any<ClientPrincipal>(), Arg.Any<CancellationToken>());
    [Fact] async Task should_not_tell_the_application_it_started() => await _notifier.DidNotReceive().Started(Arg.Any<OnBehalfSession>(), Arg.Any<OnBehalfGrant>(), Arg.Any<CancellationToken>());
}
