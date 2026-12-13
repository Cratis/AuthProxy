// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents one service allowed to obtain provider tokens.
/// </summary>
public class ProviderTokenClient
{
    /// <summary>
    /// Gets or sets the client identifier the service presents.
    /// </summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the client secret the service presents.
    /// </summary>
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the names of the OAuth providers whose tokens this client may obtain.
    /// </summary>
    public IList<string> Providers { get; set; } = [];
}
