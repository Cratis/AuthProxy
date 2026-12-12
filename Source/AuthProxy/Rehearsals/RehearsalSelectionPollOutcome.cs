// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// What the operator lock did with one poll of its live source. Recorded in telemetry in lowercase snake case.
/// </summary>
public enum RehearsalSelectionPollOutcome
{
    /// <summary>
    /// The live value was taken.
    /// </summary>
    Updated = 0,

    /// <summary>
    /// The source confirmed the live value AuthProxy holds.
    /// </summary>
    NotModified = 1,

    /// <summary>
    /// The value had a lower version than the last one seen and was ignored.
    /// </summary>
    OlderVersion = 2,

    /// <summary>
    /// The answer was not a live value and was ignored.
    /// </summary>
    Malformed = 3,

    /// <summary>
    /// The source could not be reached or answered with an error.
    /// </summary>
    Failed = 4,
}
