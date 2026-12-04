// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication;

internal static partial class ExpectedAccountMismatchLogging
{
    /// <remarks>
    /// Neither subject nor hint is logged in clear: a subject identifies a person and a hint is usually their e-mail
    /// address. The fingerprints are enough to correlate the two halves of one refused hand-off and nothing more.
    /// </remarks>
    [LoggerMessage(LogLevel.Warning, "Sign-in hand-off refused on provider {Scheme}: the account returned ({ReturnedSubjectFingerprint}) is not the account the hand-off expected ({ExpectedSubjectFingerprint}) - no session was established")]
    internal static partial void ExpectedAccountMismatched(
        this ILogger logger,
        string scheme,
        string returnedSubjectFingerprint,
        string expectedSubjectFingerprint);

    [LoggerMessage(LogLevel.Warning, "Sign-in hand-off refused on provider {Scheme}: the callback resolved no canonical identity to compare with the expected account - no session was established")]
    internal static partial void ExpectedAccountUnresolvable(this ILogger logger, string scheme);
}
