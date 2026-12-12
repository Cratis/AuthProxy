// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

/// <summary>
/// The live source closing the lock refuses new selections, even though the configured default is open.
/// </summary>
public class and_the_live_source_closed_the_lock : given.rehearsal_endpoints
{
    void Establish()
    {
        _config.Rehearsals.Selection.Source = Rehearsals.given.selection_lock.Source;
        _selectionLock.Apply(RehearsalSelectionPoll.Answered(false, 1));
        Post(WellKnownPaths.SelectRehearsal, """{ "rehearsal": "Staging" }""");
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
    [Fact] void should_name_the_closed_lock() => Body().GetProperty("error").GetString().ShouldEqual(RehearsalEndpoints.DisabledByOperator);
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
