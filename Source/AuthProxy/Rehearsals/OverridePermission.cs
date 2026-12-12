// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// What a caller may do with availability overrides, as the application confirmed it.
/// </summary>
public enum OverridePermission
{
    /// <summary>No overrides at all; none are forwarded.</summary>
    None = 0,

    /// <summary>Parts and audiences may only be switched off.</summary>
    Narrow = 1,

    /// <summary>Parts and audiences may be switched on and off. Suspensions are never overridable.</summary>
    Widen = 2,
}
