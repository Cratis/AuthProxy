// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountBinding;

/// <summary>
/// Specifies that a verified envelope binds its account to the challenge and that the account the provider returns is
/// recognised as the same one, including the hint it steers with.
/// </summary>
public class when_the_returned_subject_matches : Specification
{
    const string ProviderKey = "google";
    const string Subject = "109876543210987654321";
    const string Hint = "person.one@example.com";

    AuthenticationProperties _properties;
    bool _bound;

    async Task Because()
    {
        _properties = new AuthenticationProperties();
        _bound = await ExpectedAccountBinding.TryBind(
            given.a_hand_off.Presenting("envelope", new ExpectedAccount(ProviderKey, Subject, Hint)),
            given.a_hand_off.Providers(ProviderKey),
            given.a_hand_off.Scheme,
            _properties);
    }

    [Fact] void should_honour_the_envelope() => _bound.ShouldBeTrue();
    [Fact] void should_bind_the_expected_provider() => _properties.Items[ExpectedAccountBinding.ProviderStateKey].ShouldEqual(ProviderKey);
    [Fact] void should_bind_the_expected_subject() => _properties.Items[ExpectedAccountBinding.SubjectStateKey].ShouldEqual(Subject);

    [Fact]
    void should_steer_the_provider_with_the_disclosed_hint()
    {
        // The envelope's hint is what steers the provider on the request that follows, so it is applied as if the
        // hand-off had named it on the query string.
        LoginHintChallenge.TryGet(_properties, out var hint).ShouldBeTrue();
        hint.ShouldEqual(Hint);
    }

    [Fact]
    void should_recognise_the_expected_account()
    {
        ExpectedAccountBinding.TryRead(_properties, out var expected).ShouldBeTrue();

        ExpectedAccountBinding.Matches(expected!, new CanonicalFederatedIdentity(ProviderKey, "https://accounts.google.com", Subject)).ShouldBeTrue();
    }

    [Fact]
    void should_leave_nothing_behind_once_honoured()
    {
        // Honouring the binding consumes it: a session must not carry a constraint that already held, or the next
        // handshake it is reused on would be refused for no reason.
        var properties = new AuthenticationProperties();
        properties.Items[ExpectedAccountBinding.ProviderStateKey] = ProviderKey;
        properties.Items[ExpectedAccountBinding.SubjectStateKey] = Subject;
        properties.Items[ExpectedAccountBinding.HintStateKey] = Hint;

        ExpectedAccountBinding.Clear(properties);

        ExpectedAccountBinding.TryRead(properties, out _).ShouldBeFalse();
        properties.Items.ShouldBeEmpty();
    }

    [Fact]
    async Task should_bind_nothing_when_no_hand_off_names_an_account()
    {
        // Nothing is presented and nothing is re-armed, so the challenge is unconstrained and every existing flow is
        // byte-identical to what it was.
        var properties = new AuthenticationProperties();
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };

        (await ExpectedAccountBinding.TryBind(context, given.a_hand_off.Providers(ProviderKey), given.a_hand_off.Scheme, properties)).ShouldBeTrue();

        properties.Items.ShouldBeEmpty();
    }
}
