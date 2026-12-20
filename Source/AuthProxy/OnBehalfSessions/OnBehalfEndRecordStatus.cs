// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>How recording an on-behalf session end went.</summary>
public enum OnBehalfEndRecordStatus
{
    /// <summary>The session had already ended.</summary>
    AlreadyEnded = 0,

    /// <summary>The session ended and this caller holds the initial notification lease.</summary>
    Recorded = 1,

    /// <summary>The store did not confirm the end.</summary>
    NotConfirmed = 2,

    /// <summary>The session had already ended but its notification was not acknowledged.</summary>
    AlreadyEndedWithoutNotification = 3,

    /// <summary>The session ended, but there was no room to queue notification retries.</summary>
    RecordedWithoutRetry = 4,
}
