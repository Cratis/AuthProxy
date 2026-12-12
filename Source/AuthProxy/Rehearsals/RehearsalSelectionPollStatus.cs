// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// What the live operator-lock source answered to one poll.
/// </summary>
public enum RehearsalSelectionPollStatus
{
    /// <summary>
    /// A live value.
    /// </summary>
    Value = 0,

    /// <summary>
    /// <c language="text">304 Not Modified</c>: the value AuthProxy holds is current.
    /// </summary>
    NotModified = 1,

    /// <summary>
    /// A successful answer that is not a live value.
    /// </summary>
    Malformed = 2,

    /// <summary>
    /// No answer, or an error status.
    /// </summary>
    Failed = 3,
}
