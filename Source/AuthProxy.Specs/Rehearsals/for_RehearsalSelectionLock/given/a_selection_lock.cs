// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Time.Testing;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionLock.given;

/// <summary>
/// An operator lock configured closed, with a live source kept for ten minutes after it was last reached.
/// </summary>
public class a_selection_lock : Specification
{
    protected static readonly TimeSpan MaxStaleness = TimeSpan.FromMinutes(10);

    protected C.AuthProxy _config;
    protected FakeTimeProvider _time;
    protected RehearsalSelectionLock _lock;
    protected RehearsalSelectionPollOutcome _outcome;

    void Establish()
    {
        var source = Rehearsals.given.selection_lock.Source;
        source.MaxStaleness = MaxStaleness;
        _config = new C.AuthProxy { Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = false, Source = source } } };
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(_ => _config);
        _time = new FakeTimeProvider(new DateTimeOffset(2025, 1, 1, 12, 0, 0, TimeSpan.Zero));
        _lock = Rehearsals.given.selection_lock.For(monitor, _time);
    }
}
