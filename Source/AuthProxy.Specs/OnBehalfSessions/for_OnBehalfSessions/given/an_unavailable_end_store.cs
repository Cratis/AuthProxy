// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;

public class an_unavailable_end_store : a_session_coordinator
{
    protected override IOnBehalfSessionEnds CreateStore()
    {
        var store = Substitute.For<IOnBehalfSessionEnds>();
        store.Find(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new OnBehalfEndLookup(OnBehalfEndLookupStatus.Unavailable));
        store.IsAvailable(Arg.Any<CancellationToken>()).Returns(false);
        return store;
    }
}
