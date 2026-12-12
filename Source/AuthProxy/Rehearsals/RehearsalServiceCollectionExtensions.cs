// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Registers rehearsal selection.
/// </summary>
public static class RehearsalServiceCollectionExtensions
{
    /// <summary>
    /// Adds the services rehearsal selection uses. They are inert while the operator lock is closed.
    /// </summary>
    /// <param name="builder">The <see cref="WebApplicationBuilder"/>.</param>
    /// <returns>The builder for continuation.</returns>
    public static WebApplicationBuilder AddRehearsals(this WebApplicationBuilder builder)
    {
        builder.Services.AddMemoryCache();
        builder.Services.AddHttpClient();
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddHttpClient(RehearsalSelectionSourceReader.HttpClientName, client => client.Timeout = RehearsalSelectionSourceReader.Timeout);
        builder.Services.AddSingleton<RehearsalSelectionSourceReader>();
        builder.Services.AddSingleton<RehearsalSelectionLock>();
        builder.Services.AddSingleton<IRehearsalSelectionLock>(services => services.GetRequiredService<RehearsalSelectionLock>());
        builder.Services.AddHostedService<RehearsalSelectionSourcePoller>();
        builder.Services.AddSingleton<RehearsalCookies>();
        builder.Services.AddSingleton<IRehearsalConfirmations, RehearsalConfirmations>();
        builder.Services.AddSingleton<RehearsalResolver>();
        builder.Services.AddSingleton<RehearsalEndpoints>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, RehearsalConfigurationValidator>();
        return builder;
    }
}
