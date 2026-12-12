// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Answers whether the operator lock is open now: the one place every rehearsal decision asks.
/// </summary>
/// <remarks>
/// The answer combines the configured default, <see cref="Configuration.RehearsalSelection.Enabled"/>, with the optional
/// live source, <see cref="Configuration.RehearsalSelection.Source"/>. A fresh live value wins; without one the configured
/// default applies.
/// </remarks>
public interface IRehearsalSelectionLock
{
    /// <summary>
    /// Gets a value indicating whether rehearsals may be selected through AuthProxy now.
    /// </summary>
    bool IsOpen { get; }

    /// <summary>
    /// Gets where the current answer comes from.
    /// </summary>
    RehearsalSelectionLockSource Source { get; }
}
