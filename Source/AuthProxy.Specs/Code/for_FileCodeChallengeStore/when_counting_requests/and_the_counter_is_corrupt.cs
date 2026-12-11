// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Code.for_FileCodeChallengeStore.when_counting_requests;

[PerFactSpecificationLifecycle]
public class and_the_counter_is_corrupt : given.a_store_with_a_challenge
{
    const string Key = "client";
    static readonly TimeSpan _window = TimeSpan.FromMinutes(10);
    string _counter = null!;

    async Task Establish()
    {
        await _store.TryCount(Key, 1, _window);
        _counter = Directory.EnumerateFiles(_path, "counter-*.json").Single();
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[")]
    public async Task should_throttle_without_discarding_the_unreadable_state(string corruptState)
    {
        await File.WriteAllTextAsync(_counter, corruptState, TestContext.Current.CancellationToken);

        var allowed = await _store.TryCount(Key, 1, _window);

        allowed.ShouldBeFalse();
        (await File.ReadAllTextAsync(_counter, TestContext.Current.CancellationToken)).ShouldEqual(corruptState);
    }
}
