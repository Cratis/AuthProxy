// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>The storage used for ended on-behalf sessions and their pending notifications.</summary>
public enum OnBehalfSessionStore
{
    /// <summary>Records ends in memory on this replica only.</summary>
    Local = 0,

    /// <summary>Records ends in Redis, shared across replicas.</summary>
    Redis = 1,
}
