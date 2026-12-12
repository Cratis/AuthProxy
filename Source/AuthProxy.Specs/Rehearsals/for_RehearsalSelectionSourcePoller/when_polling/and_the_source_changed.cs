// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourcePoller.when_polling;

/// <summary>
/// The versions of one source mean nothing to another: a new URL starts again from the configured default.
/// </summary>
public class and_the_source_changed : given.a_poller
{
    async Task Establish()
    {
        _live.ETag = "\"v7\"";
        await _poller.Poll(CancellationToken.None);
        _config.Rehearsals.Selection.Source!.Url = "https://direct.example.com/environments/staging/rehearsal-selection";
        _live.Failure = new HttpRequestException("connection refused");
    }

    async Task Because() => await _poller.Poll(CancellationToken.None);

    [Fact] void should_forget_the_live_value_of_the_old_source() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Configured);
    [Fact] void should_answer_with_the_configured_default() => _lock.IsOpen.ShouldBeFalse();
    [Fact] void should_not_send_the_entity_tag_of_the_old_source() => _live.Requests[1].Headers.Contains("If-None-Match").ShouldBeFalse();
}
