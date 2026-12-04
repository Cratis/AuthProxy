// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.Authentication.for_LoginHintChallenge;

/// <summary>
/// Specifies that a well-formed hint and an explicit chooser request reach protected challenge state, and that a
/// request carrying neither records nothing.
/// </summary>
public class when_applying_a_hint : Specification
{
    const string Hint = "person.one+work@example.com";

    AuthenticationProperties _withBoth;
    AuthenticationProperties _withHintOnly;
    AuthenticationProperties _withNothing;
    bool _applied;

    void Because()
    {
        _withBoth = Apply($"?login_hint={Uri.EscapeDataString(Hint)}&select_account=1", out _applied);
        _withHintOnly = Apply($"?login_hint={Uri.EscapeDataString(Hint)}", out _);
        _withNothing = Apply("?returnUrl=%2Fdashboard", out _);
    }

    [Fact] void should_accept_the_request() => _applied.ShouldBeTrue();
    [Fact] void should_record_the_hint() => _withBoth.Items[LoginHintChallenge.PropertyKey].ShouldEqual(Hint);
    [Fact] void should_record_the_chooser_request() => LoginHintChallenge.SelectAccountRequested(_withBoth).ShouldBeTrue();
    [Fact] void should_read_the_hint_back() => Read(_withBoth).ShouldEqual(Hint);
    [Fact] void should_not_request_a_chooser_that_was_not_asked_for() => LoginHintChallenge.SelectAccountRequested(_withHintOnly).ShouldBeFalse();
    [Fact] void should_record_nothing_without_a_hint() => _withNothing.Items.ContainsKey(LoginHintChallenge.PropertyKey).ShouldBeFalse();
    [Fact] void should_read_no_hint_without_one() => LoginHintChallenge.TryGet(_withNothing, out _).ShouldBeFalse();

    [Fact]
    void should_refuse_a_hint_that_was_not_accepted_on_the_way_in()
    {
        // A value that somehow survived in protected state is still bounded on the way out, so a hint can only ever
        // be forwarded in the shape it was accepted in.
        var properties = new AuthenticationProperties();
        properties.Items[LoginHintChallenge.PropertyKey] = "person@example.com\r\nX-Injected: 1";

        LoginHintChallenge.TryGet(properties, out _).ShouldBeFalse();
    }

    static string Read(AuthenticationProperties properties)
    {
        LoginHintChallenge.TryGet(properties, out var hint).ShouldBeTrue();
        return hint;
    }

    static AuthenticationProperties Apply(string queryString, out bool applied)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = new QueryString(queryString);
        var properties = new AuthenticationProperties();
        applied = LoginHintChallenge.TryApply(context, properties);
        return properties;
    }
}
