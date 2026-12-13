// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens;

internal static partial class ProviderTokenGrantServiceLogging
{
    [LoggerMessage(LogLevel.Information, "Granted the provider token of a signed-in person at {Provider} to client {ClientId}")]
    internal static partial void Granted(this ILogger<ProviderTokenGrantService> logger, string clientId, string provider);

    [LoggerMessage(LogLevel.Warning, "Provider token request from client {ClientId} was refused: wrong client credentials")]
    internal static partial void ClientRejected(this ILogger<ProviderTokenGrantService> logger, string clientId);

    [LoggerMessage(LogLevel.Warning, "Provider token request from client {ClientId} was refused: provider {Provider} is not allowed or keeps no tokens")]
    internal static partial void ProviderNotAllowed(this ILogger<ProviderTokenGrantService> logger, string clientId, string provider);
}
