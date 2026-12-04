// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_AnotherAccountChallenge;

/// <summary>
/// Specifies that the action is hidden rather than guessed whenever the session cannot name one configured provider.
/// A link to a provider the session did not come from would start a sign-in nobody asked for.
/// </summary>
public class when_no_provider_can_be_read : Specification
{
    [Fact] void should_hide_the_action_without_a_session() => Hidden(AnotherAccountChallenge.ForSession(new DefaultHttpContext()));

    [Fact] void should_hide_the_action_without_authproxys_own_marker() => Hidden(AnotherAccountChallenge.ForSession(Context(stamp: false)));

    [Fact] void should_hide_the_action_when_the_recorded_provider_is_no_longer_configured() => Hidden(AnotherAccountChallenge.ForSession(Context(scheme: "retired")));

    [Fact] void should_hide_the_action_when_asked_to() => Hidden(AnotherAccountChallenge.Hidden());

    static void Hidden(IReadOnlyDictionary<string, string> substitutions)
    {
        substitutions[AnotherAccountChallenge.UrlToken].ShouldBeEmpty();
        substitutions[AnotherAccountChallenge.HiddenToken].ShouldEqual("hidden");
    }

    static DefaultHttpContext Context(string scheme = "google", bool stamp = true)
    {
        var authentication = new C.Authentication
        {
            OidcProviders = [new C.OidcProvider { Name = "Google", Authority = "https://accounts.google.com", ClientId = "c", ClientSecret = "s" }]
        };
        var monitor = Substitute.For<IOptionsMonitor<C.Authentication>>();
        monitor.CurrentValue.Returns(authentication);

        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "subject")], "provider"));
        var properties = new AuthenticationProperties();
        if (stamp)
        {
            SessionProvider.Stamp(principal, properties, scheme);
        }
        else
        {
            principal.Identities.First().AddClaim(new Claim(SessionClaims.ProviderScheme, scheme));
        }

        var services = new ServiceCollection();
        services.AddSingleton(monitor);
        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider(), User = principal };
        context.Features.Set<IAuthenticateResultFeature>(new ResultFeature
        {
            AuthenticateResult = AuthenticateResult.Success(new AuthenticationTicket(principal, properties, "Cookies"))
        });
        return context;
    }

    sealed class ResultFeature : IAuthenticateResultFeature
    {
        public AuthenticateResult? AuthenticateResult { get; set; }
    }
}
