// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourcePoller.when_polling;

/// <summary>
/// The next poll asks with the entity tag of the value held.
/// </summary>
public class again : given.a_poller
{
    async Task Establish()
    {
        _live.ETag = "\"v7\"";
        await _poller.Poll(CancellationToken.None);
    }

    async Task Because() => await _poller.Poll(CancellationToken.None);

    [Fact] void should_send_the_entity_tag_held() => _live.Requests[1].Headers.GetValues("If-None-Match").Single().ShouldEqual("\"v7\"");
}
