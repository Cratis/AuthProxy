// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Where the operator lock's current answer comes from.
/// </summary>
public enum RehearsalSelectionLockSource
{
    /// <summary>
    /// The configured default: no live source is configured, or it has not answered yet.
    /// </summary>
    Configured = 0,

    /// <summary>
    /// A fresh value from the live source.
    /// </summary>
    Live = 1,

    /// <summary>
    /// The configured default, because the live value is older than <see cref="Configuration.RehearsalSelectionSource.MaxStaleness"/>.
    /// </summary>
    Fallback = 2,
}
