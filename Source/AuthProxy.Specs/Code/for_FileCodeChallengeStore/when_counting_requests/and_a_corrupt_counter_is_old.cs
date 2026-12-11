// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Code.for_FileCodeChallengeStore.when_counting_requests;

public class and_a_corrupt_counter_is_old : given.a_store_with_a_challenge
{
    const string Key = "client";
    static readonly TimeSpan _window = TimeSpan.FromMinutes(10);
    bool _allowed;

    async Task Establish()
    {
        await _store.TryCount(Key, 1, _window);
        var counter = Directory.EnumerateFiles(_path, "counter-*.json").Single();
        await File.WriteAllTextAsync(counter, string.Empty);
        File.SetLastWriteTimeUtc(counter, _time.GetUtcNow().UtcDateTime.AddHours(-3));
    }

    async Task Because()
    {
        var restarted = new FileCodeChallengeStore(_path, _time);
        await restarted.Create(_challenge with { Id = "challenge-2" });
        _allowed = await restarted.TryCount(Key, 1, _window);
    }

    [Fact] void should_not_allow_a_request_after_sweeping_old_state() => _allowed.ShouldBeFalse();
}
