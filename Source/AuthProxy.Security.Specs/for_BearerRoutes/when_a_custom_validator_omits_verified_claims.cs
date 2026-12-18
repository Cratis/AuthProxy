// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Claims;
using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.Rehearsals;
using Cratis.AuthProxy.Security.for_V2.given;
using Microsoft.AspNetCore.Http;
using NSubstitute;

namespace Cratis.AuthProxy.Security.for_BearerRoutes;

public class when_a_custom_validator_omits_verified_claims
{
    [Theory]
    [InlineData(null, null)]
    [InlineData("deployment", "")]
    [InlineData("", "preview:")]
    public async Task should_refuse_without_forwarding_when_a_token_selector_requires_claims(string? claim, string? prefix)
    {
        using var gate = new OAuthGrantGate();
        gate.Service.ForwardedIdentity = new() { Version = "v1" };
        gate.Route.Rehearsals = claim is null ? null : new() { ClaimType = claim, ScopePrefix = prefix! };
        var validator = Substitute.For<IBearerTokenValidator>();
        var projected = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "person")], "Bearer"));
        validator.Validate(gate.Http.Request, Arg.Any<ResolvedBearerRoute>(), Arg.Any<CancellationToken>())
            .Returns(BearerTokenValidation.Success(projected, "tenant-a"));

        await gate.Invoke(gate.Mint(), validator: validator);

        await gate.Forwarder.DidNotReceiveWithAnyArgs().Forward(default!, default!, default);
        Assert.Equal(StatusCodes.Status403Forbidden, gate.Http.Response.StatusCode);
        Assert.Equal("no-store", gate.Http.Response.Headers.CacheControl.ToString());
    }

    [Fact]
    public async Task should_refuse_a_client_registered_rehearsal_without_forwarding_even_with_token_selectors_disabled()
    {
        const string clientId = "preview-client";
        using var gate = new OAuthGrantGate();
        gate.Service.ForwardedIdentity = new() { Version = "v1" };
        gate.Route.Rehearsals = new() { ClaimType = "", ScopePrefix = "" };
        gate.Options.CurrentValue.Rehearsals.Clients[clientId] = "preview";
        var selectionLock = Substitute.For<IRehearsalSelectionLock>();
        selectionLock.IsOpen.Returns(true);
        var validator = Substitute.For<IBearerTokenValidator>();
        var projected = new ClaimsPrincipal(new ClaimsIdentity([new Claim(BearerRouteClaims.ClientId, clientId)], "Bearer"));
        validator.Validate(gate.Http.Request, Arg.Any<ResolvedBearerRoute>(), Arg.Any<CancellationToken>())
            .Returns(BearerTokenValidation.Success(projected, "tenant-a"));

        await gate.Invoke(gate.Mint(), selectionLock, validator);

        await gate.Forwarder.DidNotReceiveWithAnyArgs().Forward(default!, default!, default);
        Assert.Equal(StatusCodes.Status403Forbidden, gate.Http.Response.StatusCode);
    }

    [Theory]
    [InlineData(true, null)]
    [InlineData(true, "preview")]
    [InlineData(false, null)]
    public async Task should_forward_when_the_validator_supplies_evidence_or_no_token_selector_needs_it(bool tokenSelector, string? rehearsal)
    {
        using var gate = new OAuthGrantGate();
        gate.Service.ForwardedIdentity = new() { Version = "v1" };
        if (!tokenSelector)
        {
            gate.Route.Rehearsals = new() { ClaimType = "", ScopePrefix = "" };
        }

        var validator = Substitute.For<IBearerTokenValidator>();
        var projected = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "person")], "Bearer"));
        validator.Validate(gate.Http.Request, Arg.Any<ResolvedBearerRoute>(), Arg.Any<CancellationToken>())
            .Returns(BearerTokenValidation.Success(projected, "tenant-a") with
            {
                VerifiedClaims = !tokenSelector ? null : rehearsal is null ? [] : [new Claim(C.BearerRouteRehearsals.DefaultClaimType, rehearsal)],
            });
        var selectionLock = Substitute.For<IRehearsalSelectionLock>();
        selectionLock.IsOpen.Returns(true);

        await gate.Invoke(gate.Mint(), selectionLock, validator);

        await gate.Forwarder.Received(1).Forward(gate.Http, Arg.Any<ResolvedBearerRoute>(), Arg.Is<BearerForwardedIdentity>(_ => _.Rehearsal == rehearsal));
    }
}
