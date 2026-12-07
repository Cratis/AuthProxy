// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.Organizations;

/// <summary>Holds the log messages for <see cref="BearerOrganizations"/>.</summary>
internal static partial class BearerOrganizationsLogging
{
    /// <summary>Logs that the organizations request could not be signed.</summary>
    /// <param name="logger">The logger to write to.</param>
    /// <param name="service">The service the route belongs to.</param>
    [LoggerMessage(LogLevel.Warning, "The organizations request for service '{Service}' could not be signed, so no organization was chosen.")]
    internal static partial void OrganizationsNotSigned(this ILogger<BearerOrganizations> logger, string service);

    /// <summary>Logs a failure status from the organizations endpoint.</summary>
    /// <param name="logger">The logger to write to.</param>
    /// <param name="service">The service the route belongs to.</param>
    /// <param name="statusCode">The status code.</param>
    [LoggerMessage(LogLevel.Warning, "The organizations endpoint of service '{Service}' answered {StatusCode}, so no organization was chosen.")]
    internal static partial void OrganizationsEndpointFailed(this ILogger<BearerOrganizations> logger, string service, int statusCode);

    /// <summary>Logs that the organizations endpoint could not be reached or understood.</summary>
    /// <param name="logger">The logger to write to.</param>
    /// <param name="service">The service the route belongs to.</param>
    /// <param name="exceptionType">The kind of failure.</param>
    [LoggerMessage(LogLevel.Warning, "The organizations endpoint of service '{Service}' was unavailable ({ExceptionType}), so no organization was chosen.")]
    internal static partial void OrganizationsEndpointUnavailable(this ILogger<BearerOrganizations> logger, string service, string exceptionType);
}
