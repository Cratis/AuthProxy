// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_AnotherAccountChallenge;

/// <summary>
/// Specifies that a page a person can only leave by coming back as somebody else offers the provider their own session
/// records, with the provider's own account chooser forced.
/// </summary>
public class when_the_session_records_an_oidc_provider : Specification
{
    IReadOnlyDictionary<string, string> _substitutions;

    void Because() => _substitutions = AnotherAccountChallenge.ForSession(Context("google"), "/dashboard");

    [Fact]
    void should_challenge_the_recorded_provider_with_a_chooser() =>
        _substitutions[AnotherAccountChallenge.UrlToken].ShouldEqual("/.cratis/login/google?returnUrl=%2Fdashboard&amp;select_account=1");

    [Fact] void should_show_the_action() => _substitutions[AnotherAccountChallenge.HiddenToken].ShouldBeEmpty();

    [Fact]
    void should_send_a_person_to_the_root_when_their_destination_is_not_relative() =>
        AnotherAccountChallenge.ForSession(Context("google"), "https://evil.test/landing")[AnotherAccountChallenge.UrlToken]
            .ShouldEqual("/.cratis/login/google?returnUrl=%2F&amp;select_account=1");

    [Fact]
    void should_name_an_account_the_envelope_disclosed()
    {
        // An account may be named when the hand-off's own verified envelope disclosed it, so the retry can steer the
        // provider straight at it rather than only asking for a chooser.
        AnotherAccountChallenge.ForScheme("google", "/", "person.one@example.com")[AnotherAccountChallenge.UrlToken]
            .ShouldEqual("/.cratis/login/google?returnUrl=%2F&amp;select_account=1&amp;login_hint=person.one@example.com");
    }

    static DefaultHttpContext Context(string scheme)
    {
        var authentication = new C.Authentication
        {
            OidcProviders = [new C.OidcProvider { Name = "Google", Authority = "https://accounts.google.com", ClientId = "c", ClientSecret = "s" }]
        };
        var monitor = Substitute.For<IOptionsMonitor<C.Authentication>>();
        monitor.CurrentValue.Returns(authentication);

        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "subject")], "provider"));
        var properties = new AuthenticationProperties();
        SessionProvider.Stamp(principal, properties, scheme);

        var services = new ServiceCollection();
        services.AddSingleton(monitor);
        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider(), User = principal };
        context.Features.Set<IAuthenticateResultFeature>(new AuthenticateResultFeature
        {
            AuthenticateResult = AuthenticateResult.Success(new AuthenticationTicket(principal, properties, "Cookies"))
        });
        return context;
    }

    sealed class AuthenticateResultFeature : IAuthenticateResultFeature
    {
        public AuthenticateResult? AuthenticateResult { get; set; }
    }
}
