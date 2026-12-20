// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>Redis settings for ended on-behalf sessions.</summary>
public class OnBehalfRedis
{
    /// <summary>The default namespace for the ended-session keys.</summary>
    public const string DefaultKeyPrefix = "Cratis.AuthProxy:OnBehalf";

    /// <summary>Gets or sets the Redis connection string. Supply this value as a secret.</summary>
    public string ConnectionString { get; set; } = string.Empty;

    /// <summary>Gets or sets whether to allow a plaintext connection for a trusted local deployment. Defaults to false.</summary>
    public bool AllowInsecureConnection { get; set; }

    /// <summary>Gets or sets the namespace for the ended-session keys. Use a dedicated prefix per deployment.</summary>
    public string KeyPrefix { get; set; } = DefaultKeyPrefix;
}
