// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountBinding;

/// <summary>
/// Specifies that only the exact account the hand-off named is recognised, and that a hand-off whose guarantee cannot
/// be honoured is refused rather than quietly allowed through — which is precisely the reported defect.
/// </summary>
public class when_the_returned_subject_differs : Specification
{
    const string ProviderKey = "google";
    const string Subject = "109876543210987654321";

    static readonly ExpectedAccount _expected = new(ProviderKey, Subject, "person.one@example.com");

    [Fact]
    void should_not_recognise_another_subject_at_the_same_provider() =>
        ExpectedAccountBinding.Matches(_expected, new CanonicalFederatedIdentity(ProviderKey, "https://accounts.google.com", "209876543210987654321")).ShouldBeFalse();

    [Fact]
    void should_not_recognise_the_same_subject_at_another_provider() =>
        ExpectedAccountBinding.Matches(_expected, new CanonicalFederatedIdentity("entra", "https://login.microsoftonline.com/t/v2.0", Subject)).ShouldBeFalse();

    [Fact]
    void should_not_recognise_a_subject_that_merely_starts_the_same() =>
        ExpectedAccountBinding.Matches(_expected, new CanonicalFederatedIdentity(ProviderKey, "https://accounts.google.com", Subject + "0")).ShouldBeFalse();

    [Fact]
    void should_not_recognise_an_unresolved_identity()
    {
        // Fails closed: with no canonical identity there is no subject to compare, and a sign-in that cannot be shown
        // to be the expected account is not it.
        ExpectedAccountBinding.Matches(_expected, null).ShouldBeFalse();
    }

    [Fact]
    async Task should_refuse_an_envelope_it_cannot_verify() =>
        (await ExpectedAccountBinding.TryBind(
            given.a_hand_off.Presenting("forged", null),
            given.a_hand_off.Providers(ProviderKey),
            given.a_hand_off.Scheme,
            new())).ShouldBeFalse();

    [Fact]
    async Task should_refuse_an_envelope_naming_another_provider() =>
        (await ExpectedAccountBinding.TryBind(
            given.a_hand_off.Presenting("envelope", new ExpectedAccount("entra", Subject, string.Empty)),
            given.a_hand_off.Providers(ProviderKey),
            given.a_hand_off.Scheme,
            new())).ShouldBeFalse();

    [Fact]
    async Task should_refuse_a_provider_that_resolves_no_canonical_subject()
    {
        // Without a canonical identity the callback resolves no subject at all, so the guarantee could never be
        // honoured on this provider — refusing says so instead of signing in regardless.
        (await ExpectedAccountBinding.TryBind(
            given.a_hand_off.Presenting("envelope", new ExpectedAccount(ProviderKey, Subject, string.Empty)),
            given.a_hand_off.Providers(string.Empty),
            given.a_hand_off.Scheme,
            new())).ShouldBeFalse();
    }

    [Fact]
    async Task should_re_arm_from_the_protected_cookie()
    {
        var properties = new Microsoft.AspNetCore.Authentication.AuthenticationProperties();
        var state = new ExpectedAccountState(ProviderKey, Subject, "person.one@example.com", "/dashboard", DateTimeOffset.UtcNow.AddMinutes(5));

        (await ExpectedAccountBinding.TryBind(
            given.a_hand_off.ReArmedWith(state),
            given.a_hand_off.Providers(ProviderKey),
            given.a_hand_off.Scheme,
            properties)).ShouldBeTrue();

        ExpectedAccountBinding.TryRead(properties, out var expected).ShouldBeTrue();
        expected!.Subject.ShouldEqual(Subject);
    }

    [Fact]
    async Task should_bind_nothing_from_a_cookie_it_cannot_unprotect()
    {
        var properties = new Microsoft.AspNetCore.Authentication.AuthenticationProperties();

        (await ExpectedAccountBinding.TryBind(
            given.a_hand_off.ReArmedWith(null),
            given.a_hand_off.Providers(ProviderKey),
            given.a_hand_off.Scheme,
            properties)).ShouldBeTrue();

        ExpectedAccountBinding.TryRead(properties, out _).ShouldBeFalse();
    }
}
