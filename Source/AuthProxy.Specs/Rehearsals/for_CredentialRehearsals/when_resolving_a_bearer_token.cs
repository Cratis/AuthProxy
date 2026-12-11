// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_CredentialRehearsals;

/// <summary>
/// A client that is not a browser runs in a rehearsal only through its credential: the token's own claim, scope or
/// role first, then its client registration, otherwise production. A token naming a rehearsal that cannot be honored
/// is refused rather than run in production.
/// </summary>
public class when_resolving_a_bearer_token
{
    const string RegisteredClient = "nightly-import";

    [Theory]
    [InlineData("rehearsal", "Staging", "", null, "Staging")]
    [InlineData("scp", "", "rehearsal:Staging", null, "Staging")]
    [InlineData("roles", "rehearsal:Staging", "", null, "Staging")]
    [InlineData("rehearsal", "Staging", "", RegisteredClient, "Staging")]
    [InlineData("scp", "", "orders.read", RegisteredClient, "Sandbox")]
    [InlineData("scp", "", "orders.read", "another-client", null)]
    [InlineData("scp", "", "orders.read", null, null)]
    public void should_choose_by_precedence(string claimType, string claimValue, string scope, string? clientId, string? expected)
    {
        var result = Resolve([(claimType, claimValue)], scope.Length == 0 ? [] : [scope], clientId, enabled: true);

        result.IsRefused.ShouldBeFalse();
        result.Rehearsal.ShouldEqual(expected);
    }

    [Theory]
    [InlineData("rehearsal:Staging", "rehearsal:Sandbox", "rehearsal_ambiguous")]
    [InlineData("rehearsal:Production", "orders.read", "rehearsal_invalid")]
    [InlineData("rehearsal:not a name", "orders.read", "rehearsal_invalid")]
    public void should_refuse_a_token_that_cannot_be_honored(string first, string second, string refusal)
    {
        var result = Resolve([], [first, second], RegisteredClient, enabled: true);

        result.Refusal.ShouldEqual(refusal);
    }

    [Fact]
    public void should_refuse_a_token_naming_a_rehearsal_while_the_lock_is_closed() =>
        Resolve([("rehearsal", "Staging")], [], null, enabled: false).Refusal.ShouldEqual("rehearsal_disabled");

    [Fact]
    public void should_run_a_registered_client_in_production_while_the_lock_is_closed()
    {
        var result = Resolve([], [], RegisteredClient, enabled: false);

        result.IsRefused.ShouldBeFalse();
        result.Rehearsal.ShouldBeNull();
    }

    [Fact]
    public void should_recognize_a_configured_claim_and_prefix_only()
    {
        var route = new C.BearerRoute { Rehearsals = new C.BearerRouteRehearsals { ClaimType = "stage", ScopePrefix = "stage." } };

        var result = CredentialRehearsals.ForBearerToken([("rehearsal", "Other")], ["stage.Staging"], null, route, Rehearsals(enabled: true));

        result.Rehearsal.ShouldEqual("Staging");
    }

    static CredentialRehearsal Resolve((string Type, string Value)[] claims, string[] scopes, string? clientId, bool enabled) =>
        CredentialRehearsals.ForBearerToken(claims, scopes, clientId, new C.BearerRoute(), Rehearsals(enabled));

    static C.Rehearsals Rehearsals(bool enabled) => new()
    {
        Selection = new C.RehearsalSelection { Enabled = enabled },
        Clients = new Dictionary<string, string> { [RegisteredClient] = "Sandbox" },
    };
}
