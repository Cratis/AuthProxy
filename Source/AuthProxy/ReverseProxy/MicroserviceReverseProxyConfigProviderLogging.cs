// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ReverseProxy;

internal static partial class MicroserviceReverseProxyConfigProviderLogging
{
    [LoggerMessage(LogLevel.Warning, "Service '{Service}' declares {Kind} '{Path}', but its forwarding policy refuses it; requests there are answered 404.")]
    internal static partial void ForwardingPathConflict(this ILogger logger, string service, string kind, string path);

    [LoggerMessage(LogLevel.Warning, "Anonymous path '{Path}' is declared by more than one service. Service '{ServingService}' serves it; the declaration on '{IgnoredService}' has no effect, and requests below that prefix will not reach it.")]
    internal static partial void AnonymousPathAlreadyClaimed(this ILogger logger, string path, string servingService, string ignoredService);

    [LoggerMessage(LogLevel.Warning, "Anonymous path '{Path}' declared by service '{Service}' was refused ({Reason}) and remains authenticated. Declare a rooted path of plain literal segments, made only of letters, digits, '-', '.', '_' and '~', that does not start with one of the paths AuthProxy reserves for itself.")]
    internal static partial void AnonymousPathRefused(this ILogger logger, string path, string service, AnonymousPathRejection reason);

    [LoggerMessage(LogLevel.Warning, "Anonymous path '{Path}' on service '{Service}' is not canonical. Rename segments ending in a dot before enabling RequireCanonicalAnonymousPaths, or requests to this path will return 404.")]
    internal static partial void NonCanonicalAnonymousPathDeclared(this ILogger logger, string path, string service);

    [LoggerMessage(LogLevel.Warning, "Anonymous path '{Path}' on service '{Service}' forwards the caller's Authorization header unchanged. AuthProxy does not validate it; the backend must.")]
    internal static partial void AnonymousPathPassesCallerAuthorization(this ILogger logger, string path, string service);
}
