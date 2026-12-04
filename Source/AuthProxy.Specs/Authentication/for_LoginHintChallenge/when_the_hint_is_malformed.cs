// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.Authentication.for_LoginHintChallenge;

/// <summary>
/// Specifies that a hint outside its bounds is refused outright and nothing is recorded. Dropping it silently is what
/// leaves the sign-in to complete as whichever account the provider defaults to.
/// </summary>
public class when_the_hint_is_malformed : Specification
{
    [Theory]
    [InlineData("")]
    [InlineData(" person@example.com")]
    [InlineData("person@example.com ")]
    [InlineData("person@example.com\r\nX-Injected: 1")]
    [InlineData("person@example.com\n")]
    [InlineData("person@example.com\t")]
    [InlineData("person@example.com%0d%0aX-Injected:%201")]
    [InlineData("person@example.com&prompt=none")]
    [InlineData("person@example.com?prompt=none")]
    [InlineData("person@example.com#fragment")]
    [InlineData("person@example.com\u0000")]
    [InlineData("persøn@example.com")]
    [InlineData("<script>alert(1)</script>")]
    [InlineData("person@example.com/../..")]
    public void should_refuse_the_hint(string hint)
    {
        LoginHintChallenge.IsWellFormed(hint).ShouldBeFalse();

        var context = Request(hint);
        var properties = new AuthenticationProperties();

        LoginHintChallenge.IsRefused(context).ShouldBeTrue();
        LoginHintChallenge.TryApply(context, properties).ShouldBeFalse();
        properties.Items.ShouldBeEmpty();
    }

    [Fact]
    public void should_refuse_a_hint_beyond_its_length()
    {
        var hint = new string('a', LoginHintChallenge.MaximumLength - 10) + "@test.test";

        hint.Length.ShouldEqual(LoginHintChallenge.MaximumLength);
        LoginHintChallenge.IsWellFormed(hint).ShouldBeTrue();
        LoginHintChallenge.IsWellFormed(hint + "a").ShouldBeFalse();
        LoginHintChallenge.IsRefused(Request(hint + "a")).ShouldBeTrue();
    }

    [Fact]
    public void should_not_refuse_a_request_without_a_hint() =>
        LoginHintChallenge.IsRefused(new DefaultHttpContext()).ShouldBeFalse();

    [Fact]
    public void should_carry_no_malformed_hint_across_a_callback_host_bounce()
    {
        var query = new Dictionary<string, string?>(StringComparer.Ordinal);

        LoginHintChallenge.Preserve(Request("person@example.com\r\n"), query);

        query.ShouldBeEmpty();
    }

    static DefaultHttpContext Request(string hint)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = QueryString.Create(LoginHintChallenge.QueryKey, hint);
        return context;
    }
}
