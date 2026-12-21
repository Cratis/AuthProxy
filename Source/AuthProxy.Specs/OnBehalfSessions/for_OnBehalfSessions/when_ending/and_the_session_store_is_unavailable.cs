// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_ending;

public class and_the_session_store_is_unavailable : an_unavailable_end_store
{
    OnBehalfEndStatus _result;

    void Establish() => Carry(Sessions.At(_start));

    async Task Because() => _result = await _sessions.End(_context, OnBehalfSessionEndReason.EndedByActor);

    [Fact] void should_not_confirm_the_end() => _result.ShouldEqual(OnBehalfEndStatus.EndNotConfirmed);
    [Fact] void should_keep_the_session_cookie_for_a_retry() => SetCookie.ShouldBeEmpty();
    [Fact] async Task should_not_tell_the_application_it_ended() => await _notifier.DidNotReceiveWithAnyArgs().Ended(default!, default, default, TestContext.Current.CancellationToken);
}
