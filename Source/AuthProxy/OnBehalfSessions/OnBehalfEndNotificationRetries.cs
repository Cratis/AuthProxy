// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Resends unacknowledged end notifications leased from the ended-session store.</summary>
/// <param name="config">The AuthProxy configuration.</param>
/// <param name="ends">The ended-session store.</param>
/// <param name="notifier">Sends end notifications to the application.</param>
/// <param name="clock">The time source.</param>
/// <param name="logger">The logger.</param>
internal sealed class OnBehalfEndNotificationRetries(
    IOptionsMonitor<C.AuthProxy> config,
    IOnBehalfSessionEnds ends,
    IOnBehalfSessionNotifier notifier,
    TimeProvider clock,
    ILogger<OnBehalfEndNotificationRetries> logger) : BackgroundService
{
    /// <summary>Claims the due ends and resends their notifications.</summary>
    /// <param name="stoppingToken">Stops the retry.</param>
    /// <returns>The retry operation.</returns>
    internal async Task RetryDue(CancellationToken stoppingToken)
    {
        if (config.CurrentValue.OnBehalf is null)
        {
            return;
        }

        var due = await ends.ClaimDue(OnBehalfEndRetryPolicy.BatchSize, stoppingToken);
        await Task.WhenAll(due.Select(end => Deliver(end, stoppingToken)));
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(OnBehalfEndRetryPolicy.PollInterval, clock);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await RetryDue(stoppingToken);
                }
                catch (Exception) when (!stoppingToken.IsCancellationRequested)
                {
                    // The next tick can reclaim any undelivered notification once its lease expires.
                    logger.SessionEndRetryTickFailed();
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopped.
        }
    }

    async Task Deliver(OnBehalfPendingEnd end, CancellationToken ct)
    {
        var id = end.Session.SessionId;
        if (OnBehalfEndRetryPolicy.IsExhausted(end.EndedAt, clock.GetUtcNow()))
        {
            await Abandon(id, ct);
            return;
        }

        if (await notifier.Ended(end.Session, end.Reason, end.EndedAt, ct))
        {
            await ends.Completed(id, true, ct);
        }
        else if (OnBehalfEndRetryPolicy.IsExhausted(end.EndedAt, clock.GetUtcNow()))
        {
            await Abandon(id, ct);
        }
        else
        {
            await ends.Completed(id, false, ct);
            logger.SessionEndRetryScheduled(id);
        }
    }

    async Task Abandon(string sessionId, CancellationToken ct)
    {
        await ends.Abandon(sessionId, ct);
        logger.SessionEndNotificationAbandoned(sessionId);
    }
}
