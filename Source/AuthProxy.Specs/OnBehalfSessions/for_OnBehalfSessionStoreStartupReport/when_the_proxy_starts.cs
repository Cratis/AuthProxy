// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessionStoreStartupReport;

public class when_the_proxy_starts : Specification
{
    [Theory]
    [InlineData(C.OnBehalfSessionStore.Local, LogLevel.Warning)]
    [InlineData(C.OnBehalfSessionStore.Redis, LogLevel.Information)]
    [InlineData(null, null)]
    public async Task should_report_only_an_enabled_store(C.OnBehalfSessionStore? store, LogLevel? level)
    {
        var options = new C.AuthProxy { OnBehalf = store is { } selected ? new() { SessionStore = selected } : null };
        var logger = new RecordingLogger<OnBehalfSessionStoreStartupReport>();
        var report = new OnBehalfSessionStoreStartupReport(Options.Create(options), logger);
        await report.StartAsync(CancellationToken.None);
        if (level is { } expected)
        {
            logger.Levels.Single().ShouldEqual(expected);
        }
        else
        {
            logger.Levels.ShouldBeEmpty();
        }
    }
}
