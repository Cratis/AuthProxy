// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_AuthenticationServiceCollectionExtensions;

/// <summary>
/// Specifies that a hand-off's hint and a requested account picker reach GitHub under the parameters GitHub actually
/// reads, and that an OAuth
/// provider whose vocabulary AuthProxy does not know is redirected exactly as before — guessing a parameter name
/// there would be a silent protocol error rather than a hint.
/// </summary>
public class when_a_github_authorization_request_carries_a_login_hint : Specification
{
    const string Hint = "person.one@example.com";
    const string AuthorizationEndpoint = "https://provider.test/authorize?client_id=client-id";

    OAuthOptions _github;
    OAuthOptions _custom;
    string _hintedGitHub;
    string _unhintedGitHub;
    string _hintedCustom;
    string _chooserGitHub;
    string _chooserCustom;
    string _chooserOverStaticPrompt;

    void Establish()
    {
        var builder = WebApplication.CreateBuilder();
        const string section = C.Authentication.SectionKey;
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            [$"{section}:OAuthProviders:0:Name"] = "GitHub",
            [$"{section}:OAuthProviders:0:Type"] = nameof(C.OidcProviderType.GitHub),
            [$"{section}:OAuthProviders:0:AuthorizationEndpoint"] = "https://github.com/login/oauth/authorize",
            [$"{section}:OAuthProviders:0:TokenEndpoint"] = "https://github.com/login/oauth/access_token",
            [$"{section}:OAuthProviders:0:UserInformationEndpoint"] = "https://api.github.com/user",
            [$"{section}:OAuthProviders:0:ClientId"] = "client-id",
            [$"{section}:OAuthProviders:0:ClientSecret"] = "client-secret",
            [$"{section}:OAuthProviders:1:Name"] = "Partner",
            [$"{section}:OAuthProviders:1:AuthorizationEndpoint"] = "https://partner.test/authorize",
            [$"{section}:OAuthProviders:1:TokenEndpoint"] = "https://partner.test/token",
            [$"{section}:OAuthProviders:1:UserInformationEndpoint"] = "https://partner.test/user",
            [$"{section}:OAuthProviders:1:ClientId"] = "partner-client",
            [$"{section}:OAuthProviders:1:ClientSecret"] = "partner-secret"
        });

        builder.AddIngressAuthentication();
        var monitor = builder.Services.BuildServiceProvider().GetRequiredService<IOptionsMonitor<OAuthOptions>>();
        _github = monitor.Get("github");
        _custom = monitor.Get("partner");
    }

    async Task Because()
    {
        _hintedGitHub = await Redirect("github", _github, Hinted());
        _unhintedGitHub = await Redirect("github", _github, new AuthenticationProperties());
        _hintedCustom = await Redirect("partner", _custom, Hinted());
        _chooserGitHub = await Redirect("github", _github, ChooserRequested());
        _chooserCustom = await Redirect("partner", _custom, ChooserRequested());
        _chooserOverStaticPrompt = await Redirect("github", _github, ChooserRequested(), $"{AuthorizationEndpoint}&prompt=consent");
    }

    [Fact] void should_name_the_account_under_githubs_own_parameter() => _hintedGitHub.ShouldEqual($"{AuthorizationEndpoint}&login={Hint}");
    [Fact] void should_not_use_the_oidc_parameter_name() => _hintedGitHub.ShouldNotContain("login_hint");
    [Fact] void should_leave_an_unhinted_github_redirect_alone() => _unhintedGitHub.ShouldEqual(AuthorizationEndpoint);
    [Fact] void should_leave_another_oauth_provider_alone() => _hintedCustom.ShouldEqual(AuthorizationEndpoint);
    [Fact] void should_ask_github_for_its_account_picker() => _chooserGitHub.ShouldEqual($"{AuthorizationEndpoint}&prompt=select_account");
    [Fact] void should_not_ask_another_oauth_provider_for_a_picker() => _chooserCustom.ShouldEqual(AuthorizationEndpoint);
    [Fact] void should_replace_a_static_prompt_instead_of_sending_two() => _chooserOverStaticPrompt.ShouldEqual($"{AuthorizationEndpoint}&prompt=select_account");

    static AuthenticationProperties ChooserRequested()
    {
        var properties = new AuthenticationProperties();
        properties.Items[LoginHintChallenge.SelectAccountPropertyKey] = "1";
        return properties;
    }

    static AuthenticationProperties Hinted()
    {
        var properties = new AuthenticationProperties();
        properties.Items[LoginHintChallenge.PropertyKey] = Hint;
        return properties;
    }

    static async Task<string> Redirect(string schemeName, OAuthOptions options, AuthenticationProperties properties, string authorizationEndpoint = AuthorizationEndpoint)
    {
        var context = new DefaultHttpContext();
        var scheme = new AuthenticationScheme(schemeName, schemeName, typeof(OAuthHandler<OAuthOptions>));
        await options.Events.RedirectToAuthorizationEndpoint(
            new RedirectContext<OAuthOptions>(context, scheme, options, properties, authorizationEndpoint));
        return context.Response.Headers.Location.ToString();
    }
}
