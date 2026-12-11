// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

internal static partial class RehearsalResolverLogging
{
    [LoggerMessage(LogLevel.Warning, "The rehearsal cookie was not valid for the signed-in account and was removed")]
    internal static partial void RehearsalCookieRejected(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "The availability overrides cookie was not valid for the signed-in account and was removed")]
    internal static partial void OverridesCookieRejected(this ILogger logger);

    [LoggerMessage(LogLevel.Information, "The application no longer confirms the selected rehearsal; the request runs in production and the selection was removed")]
    internal static partial void RehearsalRefused(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "The selected rehearsal could not be confirmed because the application did not answer; the request runs in production")]
    internal static partial void RehearsalNotConfirmed(this ILogger logger);
}
