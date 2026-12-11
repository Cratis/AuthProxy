// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The outcome of asking the application to confirm a rehearsal.
/// </summary>
public enum RehearsalConfirmationStatus
{
    /// <summary>The application confirmed the rehearsal (or production) for the caller.</summary>
    Confirmed = 0,

    /// <summary>The application answered, and the caller may not run in the rehearsal.</summary>
    Refused = 1,

    /// <summary>The application could not give an authoritative answer.</summary>
    Unavailable = 2,

    /// <summary>The session has no identity that could be forwarded to ask with.</summary>
    NoIdentity = 3,
}
