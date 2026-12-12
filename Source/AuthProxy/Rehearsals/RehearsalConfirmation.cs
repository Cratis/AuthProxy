// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The application's answer to a rehearsal confirmation.
/// </summary>
/// <param name="Status">The outcome.</param>
/// <param name="Rehearsal">The confirmed rehearsal, spelled as the application declares it, or <see langword="null"/> for production.</param>
/// <param name="Permission">The availability override permission the application confirmed.</param>
public sealed record RehearsalConfirmation(RehearsalConfirmationStatus Status, string? Rehearsal, OverridePermission Permission)
{
    /// <summary>The application refused the rehearsal.</summary>
    public static readonly RehearsalConfirmation Refused = new(RehearsalConfirmationStatus.Refused, null, OverridePermission.None);

    /// <summary>The application could not answer.</summary>
    public static readonly RehearsalConfirmation Unavailable = new(RehearsalConfirmationStatus.Unavailable, null, OverridePermission.None);

    /// <summary>The session has no forwardable identity.</summary>
    public static readonly RehearsalConfirmation NoIdentity = new(RehearsalConfirmationStatus.NoIdentity, null, OverridePermission.None);
}
