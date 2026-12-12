// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Polls the live operator-lock source, one poller per AuthProxy instance, and feeds the answers to the
/// <see cref="RehearsalSelectionLock"/>.
/// </summary>
/// <remarks>
/// The first poll runs at startup without holding it up: readiness does not depend on the source. Each wait is
/// <see cref="C.RehearsalSelectionSource.RefreshInterval"/> varied by up to a tenth either way. Without a source, the
/// lock is still re-evaluated at the default interval, so a change of the configured default is reported. A change of
/// the source's URL or credential forgets the live value, because its versions belong to the old source.
/// </remarks>
/// <param name="config">The auth proxy configuration.</param>
/// <param name="reader">Reads the source.</param>
/// <param name="selectionLock">The operator lock.</param>
/// <param name="timeProvider">The clock.</param>
public sealed class RehearsalSelectionSourcePoller(
    IOptionsMonitor<C.AuthProxy> config,
    RehearsalSelectionSourceReader reader,
    RehearsalSelectionLock selectionLock,
    TimeProvider timeProvider) : BackgroundService
{
    const double Jitter = 0.1;
    (string Url, string Credential)? _polled;

    /// <summary>
    /// Varies an interval by up to a tenth either way, so replicas do not poll in step.
    /// </summary>
    /// <param name="interval">The interval.</param>
    /// <param name="sample">A sample in <c language="text">[0, 1)</c>.</param>
    /// <returns>The varied interval.</returns>
    public static TimeSpan WithJitter(TimeSpan interval, double sample) =>
        interval * (1 - Jitter + (2 * Jitter * sample));

    /// <summary>
    /// Polls the source once, if one is configured, and re-evaluates the lock.
    /// </summary>
    /// <param name="cancellationToken">Stops the poll.</param>
    /// <returns>The interval to wait before the next poll, before jitter.</returns>
    public async Task<TimeSpan> Poll(CancellationToken cancellationToken)
    {
        var source = config.CurrentValue.Rehearsals.Selection.Source;
        if (source is null || string.IsNullOrWhiteSpace(source.Url))
        {
            Forget();
            selectionLock.Evaluate();
            return C.RehearsalSelectionSource.DefaultRefreshInterval;
        }

        if (_polled != (source.Url, source.Credential))
        {
            Forget();
            _polled = (source.Url, source.Credential);
        }

        var poll = await reader.Read(source, selectionLock.ETag, cancellationToken);
        selectionLock.Apply(poll);
        return source.RefreshInterval > TimeSpan.Zero ? source.RefreshInterval : C.RehearsalSelectionSource.DefaultRefreshInterval;
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var interval = await Poll(stoppingToken);
                await Task.Delay(WithJitter(interval, Random.Shared.NextDouble()), timeProvider, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping.
        }
    }

    void Forget()
    {
        if (_polled is null)
        {
            return;
        }

        _polled = null;
        selectionLock.Reset();
    }
}
