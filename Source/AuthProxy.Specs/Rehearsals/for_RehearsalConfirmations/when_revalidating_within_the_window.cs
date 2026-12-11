// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations;

/// <summary>
/// A selection is confirmed again only once the tenant revalidation interval has passed; a new selection always asks.
/// </summary>
public class when_revalidating_within_the_window : given.a_confirming_application
{
    RehearsalConfirmation _revalidated;
    RehearsalConfirmation _reselected;

    async Task Because()
    {
        _result = await _application.Confirm(Staging);
        _revalidated = await _application.Confirm(Staging, RehearsalConfirmationPurpose.Revalidate);
        _reselected = await _application.Confirm(Staging);
    }

    [Fact] void should_answer_the_revalidation_from_the_confirmation() => _revalidated.ShouldEqual(_result);
    [Fact] void should_ask_again_for_a_new_selection() => _reselected.Status.ShouldEqual(RehearsalConfirmationStatus.Confirmed);
    [Fact] void should_ask_only_for_the_two_selections() => _application.Requests.Count.ShouldEqual(2);
    [Fact] void should_never_ask_to_revalidate() => _application.Requests.TrueForAll(_ => _.RequestUri!.Query.Contains("purpose=select", StringComparison.Ordinal)).ShouldBeTrue();
}
