// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Security.for_RehearsalSelection;

/// <summary>
/// A rehearsal the application does not confirm for the caller is refused and never stored, and the caller's own
/// header does not put a request into it either.
/// </summary>
/// <param name="harness">The running signed deployment with rehearsal selection open.</param>
[Collection(RehearsalSelectionSpecCollection.Name)]
public class when_the_application_does_not_allow_the_rehearsal(RehearsalSelectionHarness harness) : IAsyncLifetime
{
    HttpStatusCode _selected;
    string? _refusal;
    string? _cookie;
    ForwardedIdentityObservation _observed = null!;

    public async ValueTask InitializeAsync()
    {
        harness.ApplicationOrigin.Received.Clear();
        using var client = harness.CreateSecurityClient();
        var user = SecurityHarness.UniqueUser("rehearsal-refused");

        using var select = RehearsalSelectionHarness.Session(HttpMethod.Post, WellKnownPaths.SelectRehearsal, user);
        select.Content = JsonContent.Create(new { rehearsal = "Sandbox" });
        using var selected = await client.SendAsync(select, TestContext.Current.CancellationToken);
        _selected = selected.StatusCode;
        using (var body = JsonDocument.Parse(await selected.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)))
        {
            _refusal = body.RootElement.GetProperty("refusal").GetString();
        }

        _cookie = RehearsalSelectionHarness.Cookie(selected, Cookies.Rehearsal);

        using var request = RehearsalSelectionHarness.Session(HttpMethod.Get, "/api/orders", user);
        request.Headers.Add(Headers.Rehearsal, "Sandbox");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        _observed = harness.ApplicationOrigin.Received.Last(observed => observed.RawTarget.StartsWith("/base/api/orders", StringComparison.Ordinal));
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact] public void should_refuse_the_selection() => Assert.Equal(HttpStatusCode.Forbidden, _selected);
    [Fact] public void should_say_the_application_forbids_it() => Assert.Equal("forbidden", _refusal);
    [Fact] public void should_not_store_a_selection() => Assert.Null(_cookie);
    [Fact] public void should_run_the_next_request_in_production() => Assert.False(_observed.Headers.ContainsKey(Headers.Rehearsal));
    [Fact] public void should_sign_it_with_the_identity_proof() => Assert.StartsWith("v1.active-1.", _observed.Proof, StringComparison.Ordinal);
}
