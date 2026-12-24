// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using StackExchange.Redis;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Reports which ended-session store this replica selected at startup.</summary>
/// <param name="config">The AuthProxy configuration.</param>
/// <param name="logger">The logger.</param>
internal sealed class OnBehalfSessionStoreStartupReport(IOptions<C.AuthProxy> config, ILogger<OnBehalfSessionStoreStartupReport> logger) : IHostedService
{
    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (config.Value.OnBehalf is { } settings)
        {
            if (settings.SessionStore == C.OnBehalfSessionStore.Redis)
            {
                logger.RedisSessionStoreSelected(settings.Redis?.KeyPrefix ?? C.OnBehalfRedis.DefaultKeyPrefix);
                if (settings.Redis is { } redis && !ConfigurationOptions.Parse(redis.ConnectionString).Ssl)
                {
                    logger.RedisSessionStoreUsesPlaintext();
                }
            }
            else
            {
                logger.LocalSessionStoreSelected();
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
