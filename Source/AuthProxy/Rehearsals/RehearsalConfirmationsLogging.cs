// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

internal static partial class RehearsalConfirmationsLogging
{
    [LoggerMessage(LogLevel.Warning, "No service confirms rehearsal selections; set Rehearsals:Selection:Service or declare one default service with a backend")]
    internal static partial void NoConfirmingService(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "The rehearsal confirmation was not sent to service {ServiceName} because forwarded identity signing was refused")]
    internal static partial void ConfirmationNotSigned(this ILogger logger, string serviceName);

    [LoggerMessage(LogLevel.Warning, "The rehearsal confirmation endpoint of service {ServiceName} could not be reached ({ExceptionType})")]
    internal static partial void ConfirmationUnavailable(this ILogger logger, string serviceName, string exceptionType);

    [LoggerMessage(LogLevel.Warning, "The rehearsal confirmation endpoint of service {ServiceName} returned unexpected status {StatusCode}")]
    internal static partial void ConfirmationFailed(this ILogger logger, string serviceName, int statusCode);

    [LoggerMessage(LogLevel.Warning, "The rehearsal confirmation endpoint of service {ServiceName} did not return a usable response ({ExceptionType})")]
    internal static partial void ConfirmationUnreadable(this ILogger logger, string serviceName, string exceptionType);
}
