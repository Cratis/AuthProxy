// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourceReader.given;

public class a_live_source : Specification
{
    protected Rehearsals.given.LiveSource _live;
    protected RehearsalSelectionPoll _poll;

    void Establish() => _live = new();
}
