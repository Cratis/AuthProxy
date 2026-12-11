// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_RehearsalSelection;

/// <summary>
/// A user selects a rehearsal, the application confirms it under the signed identity, and every later request reaches
/// the backend in that rehearsal under a v3 proof — whatever the caller sends in the header itself.
/// </summary>
/// <param name="harness">The running signed deployment with rehearsal selection open.</param>
[Collection(RehearsalSelectionSpecCollection.Name)]
public class when_a_selected_rehearsal_reaches_the_backend(RehearsalSelectionHarness harness) : IAsyncLifetime
{
    HttpStatusCode _selected;
    HttpStatusCode _status;
    string? _cookie;
    ForwardedIdentityObservation _confirmation = null!;
    ForwardedIdentityObservation _observed = null!;

    public async ValueTask InitializeAsync()
    {
        harness.ApplicationOrigin.Received.Clear();
        using var client = harness.CreateSecurityClient();
        var user = SecurityHarness.UniqueUser("rehearsal");

        using var select = RehearsalSelectionHarness.Session(HttpMethod.Post, WellKnownPaths.SelectRehearsal, user);
        select.Content = JsonContent.Create(new { rehearsal = "staging" });
        using var selected = await client.SendAsync(select, TestContext.Current.CancellationToken);
        _selected = selected.StatusCode;
        _cookie = RehearsalSelectionHarness.Cookie(selected, Cookies.Rehearsal);
        _confirmation = harness.ApplicationOrigin.Received.Last(observed => observed.RawTarget.Contains(WellKnownPaths.RehearsalsSelectable, StringComparison.Ordinal));

        using var request = RehearsalSelectionHarness.Session(HttpMethod.Get, "/api/orders", user, _cookie!);
        request.Headers.Add(Headers.Rehearsal, "Forged");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        _status = response.StatusCode;
        _observed = harness.ApplicationOrigin.Received.Last(observed => observed.RawTarget.StartsWith("/base/api/orders", StringComparison.Ordinal));
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] public void should_accept_the_selection() => Assert.Equal(HttpStatusCode.OK, _selected);
    [Fact] public void should_store_the_selection_in_a_sealed_cookie() => Assert.NotNull(_cookie);
    [Fact] public void should_confirm_the_selection_with_the_application() => Assert.EndsWith($"{WellKnownPaths.RehearsalsSelectable}?purpose=select&rehearsal=staging", _confirmation.RawTarget, StringComparison.Ordinal);
    [Fact] public void should_confirm_under_the_signed_identity() => Assert.True(_confirmation.Verified);
    [Fact] public void should_reach_the_backend() => Assert.Equal(HttpStatusCode.OK, _status);
    [Fact] public void should_forward_the_confirmed_rehearsal_not_the_callers() => Assert.Equal("Staging", Assert.Single(_observed.Headers[Headers.Rehearsal]));
    [Fact] public void should_sign_it_with_the_proof_covering_the_rehearsal() => Assert.StartsWith("v3.active-1.", _observed.Proof, StringComparison.Ordinal);
    [Fact] public void should_be_accepted_by_the_independent_verifier() => Assert.True(_observed.Verified);
    [Fact] public void should_not_forward_the_rehearsal_cookie() => Assert.DoesNotContain(Cookies.Rehearsal, _observed.Headers.GetValueOrDefault("Cookie")?.Single() ?? string.Empty, StringComparison.Ordinal);

    [Fact]
    public void should_reject_a_changed_rehearsal()
    {
        var headers = _observed.Headers.ToDictionary(header => header.Key, header => header.Value, StringComparer.OrdinalIgnoreCase);
        headers[Headers.Rehearsal] = ["Sandbox"];
        Assert.False(ForwardedIdentityVerifier.Verify(_observed with { Headers = headers }, harness.ApplicationOrigin.Audience, harness.ApplicationOrigin.KeyId, harness.ApplicationOrigin.Secret.ToArray()));
    }

    [Fact]
    public void should_reject_an_added_override()
    {
        var headers = _observed.Headers.ToDictionary(header => header.Key, header => header.Value, StringComparer.OrdinalIgnoreCase);
        headers[Headers.AvailabilityOverrides] = ["v1.0123456789abcdef.AQ"];
        headers[Headers.AvailabilityOverridePermission] = ["widen"];
        Assert.False(ForwardedIdentityVerifier.Verify(_observed with { Headers = headers }, harness.ApplicationOrigin.Audience, harness.ApplicationOrigin.KeyId, harness.ApplicationOrigin.Secret.ToArray()));
    }
}
