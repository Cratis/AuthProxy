// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication.for_LoginHintChallenge;

/// <summary>
/// Specifies that a hand-off's hints survive the bounce to the callback host, where the handshake actually runs.
/// Losing them there would leave the provider unsteered on the one request that reaches it.
/// </summary>
public class when_preserving_across_a_callback_host_bounce : Specification
{
    const string Hint = "person.one@example.com";

    Dictionary<string, string?> _withBoth;
    Dictionary<string, string?> _withNothing;

    void Because()
    {
        _withBoth = Preserve($"?login_hint={Uri.EscapeDataString(Hint)}&select_account=1");
        _withNothing = Preserve("?returnUrl=%2F");
    }

    [Fact] void should_carry_the_hint() => _withBoth[LoginHintChallenge.QueryKey].ShouldEqual(Hint);
    [Fact] void should_carry_the_chooser_request() => _withBoth[LoginHintChallenge.SelectAccountQueryKey].ShouldEqual("1");
    [Fact] void should_carry_nothing_of_its_own() => _withNothing.ShouldBeEmpty();

    [Fact]
    void should_build_a_retry_that_names_the_account_and_forces_a_chooser() =>
        LoginHintChallenge.Login("google", "/dashboard", Hint)
            .ShouldEqual($"/.cratis/login/google?returnUrl=%2Fdashboard&select_account=1&login_hint={Hint}");

    [Fact]
    void should_build_a_retry_without_an_account_it_may_not_disclose() =>
        LoginHintChallenge.Login("google", "/dashboard").ShouldEqual("/.cratis/login/google?returnUrl=%2Fdashboard&select_account=1");

    static Dictionary<string, string?> Preserve(string queryString)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = new QueryString(queryString);
        var query = new Dictionary<string, string?>(StringComparer.Ordinal);
        LoginHintChallenge.Preserve(context, query);
        return query;
    }
}
