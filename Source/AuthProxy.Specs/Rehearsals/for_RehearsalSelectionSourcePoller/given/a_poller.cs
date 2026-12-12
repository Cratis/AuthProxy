// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourcePoller.given;

/// <summary>
/// A poller for a live source, feeding an operator lock configured closed.
/// </summary>
public class a_poller : Specification
{
    protected C.AuthProxy _config;
    protected Rehearsals.given.LiveSource _live;
    protected RehearsalSelectionLock _lock;
    protected RehearsalSelectionSourcePoller _poller;
    protected TimeSpan _next;

    void Establish()
    {
        _live = new();
        _config = new C.AuthProxy { Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = false, Source = _live.Source } } };
        _config.Rehearsals.Selection.Source.RefreshInterval = TimeSpan.FromSeconds(45);
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(_ => _config);
        _lock = Rehearsals.given.selection_lock.For(monitor);
        _poller = new(monitor, _live.Reader, _lock, TimeProvider.System);
    }
}
