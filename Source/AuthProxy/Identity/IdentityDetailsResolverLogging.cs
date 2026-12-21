// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity;

internal static partial class IdentityDetailsResolverLogging
{
    [LoggerMessage(LogLevel.Debug, "Identity details resolved and stored in cookie for user {UserId}")]
    internal static partial void IdentityDetailsCookieWritten(this ILogger logger, string userId);

    [LoggerMessage(LogLevel.Debug, "Identity details served from cache for user {UserId}")]
    internal static partial void IdentityDetailsCacheHit(this ILogger logger, string userId);

    [LoggerMessage(LogLevel.Warning, "Identity epoch cache unavailable during {Operation}; remembered identity will not be reused for this account on this replica")]
    internal static partial void IdentityEpochCacheUnavailable(this ILogger logger, string operation);

    [LoggerMessage(LogLevel.Debug, "Calling identity endpoint {Url} for service '{Service}'")]
    internal static partial void CallingIdentityEndpoint(this ILogger logger, string url, string service);

    [LoggerMessage(LogLevel.Debug, "Calling identity endpoint for service '{Service}' with UserId={UserId}")]
    internal static partial void CallingIdentityEndpointWithPrincipal(this ILogger logger, string service, string userId);

    [LoggerMessage(LogLevel.Error, "The on-behalf assertion for the identity endpoint of service '{Service}' could not be issued; the endpoint was not called")]
    internal static partial void OnBehalfAssertionUnavailable(this ILogger logger, string service);

    [LoggerMessage(Message = "Error calling identity endpoint for service '{Service}'")]
    internal static partial void ErrorCallingIdentityEndpoint(this ILogger logger, Exception exception, string service, LogLevel level);

    [LoggerMessage(LogLevel.Debug, "Service '{Service}' returned 403 for user {UserId} - access denied")]
    internal static partial void IdentityEndpointForbidden(this ILogger logger, string service, string userId);

    [LoggerMessage(Message = "Identity endpoint for '{Service}' returned {StatusCode}. Identity details skipped.")]
    internal static partial void IdentityEndpointUnsuccessful(this ILogger logger, string service, int statusCode, LogLevel level);

    [LoggerMessage(Message = "Could not parse identity response from '{Service}'")]
    internal static partial void CouldNotParseIdentityResponse(this ILogger logger, Exception exception, string service, LogLevel level);

    // The reason is an enumeration value rather than anything the service said. A denial has to be
    // diagnosable, and the tempting way to make it so is to log the answer that produced it — which is a
    // response body from a system that knows exactly who the caller is.
    [LoggerMessage(LogLevel.Warning, "Identity verification for service '{Service}' denied the request: {Reason}")]
    internal static partial void IdentityVerificationDenied(this ILogger logger, string service, IdentityVerificationReason reason);

    [LoggerMessage(Message = "The identity answer from '{Service}' named {Count} roles that were not kept: a role must be a trimmed, printable string of at most 128 characters, and one answer contributes at most 100")]
    internal static partial void AnsweredRolesIgnored(this ILogger logger, string service, int count, LogLevel level);

    [LoggerMessage(LogLevel.Warning, "The roles for service '{Service}' were limited to {Maximum}; {Count} more were not forwarded")]
    internal static partial void ServiceRolesLimited(this ILogger logger, string service, int maximum, int count);

    [LoggerMessage(LogLevel.Warning, "Identity resolution for user {UserId} did not get its turn within the configured verification budget")]
    internal static partial void IdentityResolutionQueueExhausted(this ILogger logger, string userId);

    [LoggerMessage(LogLevel.Warning, "The identity details are {Length} characters once encoded, over the {Maximum} a cookie may carry. The identity cookie is not written; the service should publish a smaller identity.")]
    internal static partial void IdentityCookieTooLarge(this ILogger logger, int length, int maximum);
}
