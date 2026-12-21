// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfConfigurationValidator.when_validating;

public class and_selecting_a_session_store : Specification
{
    [Theory]
    [InlineData(C.OnBehalfSessionStore.Redis, "redis.example.test", "ends", true)]
    [InlineData(C.OnBehalfSessionStore.Redis, null, "ends", false)]
    [InlineData(C.OnBehalfSessionStore.Redis, "redis.example.test", "{ends}", false)]
    [InlineData(C.OnBehalfSessionStore.Local, "redis.example.test", "ends", false)]
    [InlineData((C.OnBehalfSessionStore)2, null, "ends", false)]
    public void should_accept_only_a_valid_store(C.OnBehalfSessionStore store, string? connection, string prefix, bool expected)
    {
        var configuration = new OnBehalfConfiguration();
        var onBehalf = configuration.Value.OnBehalf!;
        onBehalf.SessionStore = store;
        onBehalf.Redis = connection is null ? null : new() { ConnectionString = connection, KeyPrefix = prefix };
        new OnBehalfConfigurationValidator().Validate(null, configuration.Value).Succeeded.ShouldEqual(expected);
    }
}
