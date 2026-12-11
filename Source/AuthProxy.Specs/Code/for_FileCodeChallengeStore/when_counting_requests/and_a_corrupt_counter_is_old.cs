// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Code.for_FileCodeChallengeStore.when_counting_requests;

[PerFactSpecificationLifecycle]
public class and_a_corrupt_counter_is_old : given.a_store_with_a_challenge
{
    const string Key = "client";
    static readonly TimeSpan _window = TimeSpan.FromHours(6);
    string _counter = null!;

    async Task Establish()
    {
        await _store.TryCount(Key, 1, _window);
        _counter = Directory.EnumerateFiles(_path, "counter-*.json").Single();
        await File.WriteAllTextAsync(_counter, string.Empty);
        File.SetLastWriteTimeUtc(_counter, _time.GetUtcNow().UtcDateTime.AddHours(-3));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task should_throttle_for_the_whole_window_even_if_swept(bool knowsWindow)
    {
        var restarted = knowsWindow
            ? new FileCodeChallengeStore(_path, _time, _window)
            : new FileCodeChallengeStore(_path, _time);
        await restarted.Create(_challenge with { Id = "challenge-2" });
        var allowedImmediately = await restarted.TryCount(Key, 1, _window);
        File.SetLastWriteTimeUtc(_counter, _time.GetUtcNow().UtcDateTime);

        _time.Advance(_window - TimeSpan.FromSeconds(1));
        await restarted.Create(_challenge with { Id = "challenge-3" });
        var allowedBeforeExpiration = await restarted.TryCount(Key, 1, _window);

        _time.Advance(TimeSpan.FromSeconds(1));
        var allowedAtExpiration = await restarted.TryCount(Key, 1, _window);

        allowedImmediately.ShouldBeFalse();
        allowedBeforeExpiration.ShouldBeFalse();
        allowedAtExpiration.ShouldBeTrue();
    }
}
