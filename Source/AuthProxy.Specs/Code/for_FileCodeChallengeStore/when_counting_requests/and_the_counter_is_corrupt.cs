// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Code.for_FileCodeChallengeStore.when_counting_requests;

[PerFactSpecificationLifecycle]
public class and_the_counter_is_corrupt : given.a_store_with_a_challenge
{
    const string Key = "client";
    const int Limit = 3;
    static readonly TimeSpan _window = TimeSpan.FromMinutes(10);
    string _counter = null!;

    async Task Establish()
    {
        await _store.TryCount(Key, Limit, _window);
        _counter = Directory.EnumerateFiles(_path, "counter-*.json").Single();
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[")]
    public async Task should_throttle_for_one_full_window_then_recover(string corruptState)
    {
        await File.WriteAllTextAsync(_counter, corruptState, TestContext.Current.CancellationToken);

        var allowedImmediately = await _store.TryCount(Key, Limit, _window);
        _time.Advance(_window - TimeSpan.FromSeconds(1));
        var restarted = new FileCodeChallengeStore(_path, _time);
        var allowedBeforeExpiration = await restarted.TryCount(Key, Limit, _window);
        _time.Advance(TimeSpan.FromSeconds(1));
        var allowedAtExpiration = await restarted.TryCount(Key, Limit, _window);

        allowedImmediately.ShouldBeFalse();
        allowedBeforeExpiration.ShouldBeFalse();
        allowedAtExpiration.ShouldBeTrue();
    }
}
