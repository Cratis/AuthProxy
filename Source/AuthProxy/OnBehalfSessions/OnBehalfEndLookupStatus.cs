// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>The outcome of looking up an ended on-behalf session.</summary>
public enum OnBehalfEndLookupStatus
{
    /// <summary>No end is recorded.</summary>
    NotEnded = 0,

    /// <summary>The session ended.</summary>
    Ended = 1,

    /// <summary>The store could not answer.</summary>
    Unavailable = 2,
}
