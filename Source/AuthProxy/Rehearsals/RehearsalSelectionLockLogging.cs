// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

internal static partial class RehearsalSelectionLockLogging
{
    [LoggerMessage(LogLevel.Information, "The rehearsal selection operator lock is {State} (source {Source})")]
    internal static partial void LockInitial(this ILogger logger, string state, string source);

    [LoggerMessage(LogLevel.Warning, "The rehearsal selection operator lock changed from {Old} to {New} (source {Source})")]
    internal static partial void LockChanged(this ILogger logger, string old, string @new, string source);

    [LoggerMessage(LogLevel.Warning, "The live rehearsal selection source has not been reached within MaxStaleness; the configured default applies until it answers")]
    internal static partial void LiveValueStale(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "The live rehearsal selection source answered version {Version}, lower than version {Current} already seen; the answer was ignored")]
    internal static partial void OlderVersionIgnored(this ILogger logger, long version, long current);

    [LoggerMessage(LogLevel.Warning, "The live rehearsal selection source answered something that is not a JSON object with a boolean enabled and an integer version; the answer was ignored")]
    internal static partial void MalformedValueIgnored(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "The live rehearsal selection source answered {StatusCode}; the last live value is kept until MaxStaleness has passed")]
    internal static partial void SourceAnsweredError(this ILogger logger, int statusCode);

    [LoggerMessage(LogLevel.Warning, "The live rehearsal selection source could not be reached ({ExceptionType}); the last live value is kept until MaxStaleness has passed")]
    internal static partial void SourceUnreachable(this ILogger logger, string exceptionType);
}
