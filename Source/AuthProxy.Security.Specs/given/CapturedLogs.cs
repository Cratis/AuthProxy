// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Cratis.AuthProxy.Security.given;

/// <summary>
/// Keeps every warning and error a harness's proxy wrote, so a spec can assert on what a deployment would
/// have been told.
/// </summary>
/// <remarks>
/// Logging is part of the operator-facing behavior when no trusted proxies are configured. These captures
/// let specs check that startup and ignored-header warnings explain which settings to configure.
/// </remarks>
/// <param name="minimumLevel">
/// The lowest level recorded. Warnings and above by default; a spec showing that a value never reaches a log at all
/// has to record every level, because "not logged" is only worth asserting against everything that is.
/// </param>
public sealed class CapturedLogs(LogLevel minimumLevel = LogLevel.Warning) : ILoggerProvider
{
    readonly ConcurrentQueue<(LogLevel Level, EventId Event, string Message)> _entries = new();

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new Sink(_entries, minimumLevel);

    /// <inheritdoc/>
    public void Dispose()
    {
    }

    /// <summary>
    /// Gets whether anything logged mentions all of the given fragments.
    /// </summary>
    /// <param name="fragments">The fragments that must all appear in one message.</param>
    /// <returns><see langword="true"/> when one message mentions them all; otherwise <see langword="false"/>.</returns>
    public bool Mentioning(params string[] fragments) =>
        _entries.Any(entry => fragments.All(fragment => entry.Message.Contains(fragment, StringComparison.Ordinal)));

    /// <summary>Counts occurrences of a named warning event.</summary>
    /// <param name="eventName">The structured event name.</param>
    /// <returns>The number of matching warnings.</returns>
    public int CountWarnings(string eventName) => _entries.Count(entry => entry.Level == LogLevel.Warning && entry.Event.Name == eventName);

    /// <summary>
    /// Records structured events and formatted messages into the owning capture.
    /// </summary>
    /// <param name="entries">Where to record them.</param>
    /// <param name="minimumLevel">The lowest level recorded.</param>
    sealed class Sink(ConcurrentQueue<(LogLevel Level, EventId Event, string Message)> entries, LogLevel minimumLevel) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= minimumLevel;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                entries.Enqueue((logLevel, eventId, formatter(state, exception)));
            }
        }
    }
}
