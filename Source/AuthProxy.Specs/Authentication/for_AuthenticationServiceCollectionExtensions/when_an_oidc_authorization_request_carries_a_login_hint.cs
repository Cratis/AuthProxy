// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Cratis.AuthProxy.Authentication.for_AuthenticationServiceCollectionExtensions;

/// <summary>
/// Specifies that one sign-in's own hints reach the authorization request of the provider it is for, that a requested
/// chooser outranks a statically configured prompt, and that a required fresh authentication still outranks both.
/// </summary>
public class when_an_oidc_authorization_request_carries_a_login_hint : given.gated_oidc_providers
{
    const string Hint = "person.one@example.com";

    OpenIdConnectMessage _hinted;
    OpenIdConnectMessage _hintedWithChooser;
    OpenIdConnectMessage _hintedWithRequiredFreshness;
    OpenIdConnectMessage _unhinted;

    async Task Because()
    {
        _hinted = await Redirect(Properties(Hint));
        _hintedWithChooser = await Redirect(Properties(Hint, selectAccount: true));
        _hintedWithRequiredFreshness = await Redirect(Properties(Hint, selectAccount: true, maxAge: "120"));
        _unhinted = await Redirect(new AuthenticationProperties());
    }

    [Fact] void should_name_the_expected_account() => _hinted.LoginHint.ShouldEqual(Hint);
    [Fact] void should_keep_the_configured_prompt_when_no_chooser_was_asked_for() => _hinted.Prompt.ShouldEqual("login");
    [Fact] void should_ask_for_the_providers_chooser() => _hintedWithChooser.Prompt.ShouldEqual("select_account");

    [Fact]
    void should_replace_a_statically_configured_prompt()
    {
        // The strict provider configures prompt=login for every sign-in. Steering one hand-off to one account is the
        // whole point of the chooser, so a deployment-wide static value must not outrank it.
        _hintedWithChooser.Prompt.ShouldNotEqual("login");
    }

    [Fact] void should_keep_the_configured_parameters_alongside_the_hint() => _hintedWithChooser.GetParameter("connection").ShouldEqual("email");

    [Fact] void should_let_a_required_fresh_authentication_win() => _hintedWithRequiredFreshness.Prompt.ShouldEqual("login");
    [Fact] void should_still_bound_the_authentication_age() => _hintedWithRequiredFreshness.MaxAge.ShouldEqual("120");
    [Fact] void should_still_name_the_account_for_a_fresh_authentication() => _hintedWithRequiredFreshness.LoginHint.ShouldEqual(Hint);

    [Fact] void should_name_no_account_without_a_hint() => _unhinted.LoginHint.ShouldBeNull();

    static AuthenticationProperties Properties(string? hint = null, bool selectAccount = false, string? maxAge = null)
    {
        var properties = new AuthenticationProperties();
        if (hint is not null) properties.Items[LoginHintChallenge.PropertyKey] = hint;
        if (selectAccount) properties.Items[LoginHintChallenge.SelectAccountPropertyKey] = "1";
        if (maxAge is not null) properties.Items[FreshAuthenticationChallenge.PropertyKey] = maxAge;
        return properties;
    }

    async Task<OpenIdConnectMessage> Redirect(AuthenticationProperties properties)
    {
        var scheme = new AuthenticationScheme("strict", "strict", typeof(OpenIdConnectHandler));
        var message = new OpenIdConnectMessage();
        await _strictOptions.Events.OnRedirectToIdentityProvider(
            new RedirectContext(Context(), scheme, _strictOptions, properties) { ProtocolMessage = message });
        return message;
    }
}
