// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.given;

/// <summary>
/// Builds the operator lock the way AuthProxy does, bound to a configuration.
/// </summary>
public static class selection_lock
{
    /// <summary>
    /// The live source a specification closes or opens the lock from.
    /// </summary>
    public static C.RehearsalSelectionSource Source => new()
    {
        Url = "https://direct.example.com/environments/production/rehearsal-selection",
        Credential = new string('c', C.RehearsalSelectionSource.MinimumCredentialLength),
    };

    /// <summary>
    /// Creates the lock.
    /// </summary>
    /// <param name="config">The configuration.</param>
    /// <param name="timeProvider">The clock; the system clock when not given.</param>
    /// <returns>The lock.</returns>
    public static RehearsalSelectionLock For(IOptionsMonitor<C.AuthProxy> config, TimeProvider? timeProvider = null) =>
        new(config, timeProvider ?? TimeProvider.System, Substitute.For<ILogger<RehearsalSelectionLock>>());
}
