// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens;

/// <summary>
/// Represents the outcome of a provider token grant.
/// </summary>
/// <param name="StatusCode">The HTTP status code to answer with.</param>
/// <param name="AccessToken">The access token, on success.</param>
/// <param name="ErrorCode">The error code, on failure.</param>
public sealed record ProviderTokenGrantResult(int StatusCode, string? AccessToken, string? ErrorCode)
{
    /// <summary>
    /// Gets a value indicating whether a token was granted.
    /// </summary>
    public bool Succeeded => AccessToken is not null;

    /// <summary>
    /// Creates a successful result.
    /// </summary>
    /// <param name="accessToken">The access token.</param>
    /// <returns>The result.</returns>
    public static ProviderTokenGrantResult Success(string accessToken) => new(StatusCodes.Status200OK, accessToken, null);

    /// <summary>
    /// Creates a failed result.
    /// </summary>
    /// <param name="statusCode">The HTTP status code.</param>
    /// <param name="errorCode">The error code.</param>
    /// <returns>The result.</returns>
    public static ProviderTokenGrantResult Error(int statusCode, string errorCode) => new(statusCode, null, errorCode);
}
