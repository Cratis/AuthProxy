// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentityCanonicalInput;

/// <summary>
/// AuthProxy refuses to sign rehearsal headers it would never have written itself, so a defect elsewhere cannot turn a
/// forged or malformed value into a proven one.
/// </summary>
public class when_a_rehearsal_header_is_not_one_authproxy_writes
{
    [Theory]
    [InlineData("Production", null, null)]
    [InlineData("not a name", null, null)]
    [InlineData("Staging", "v1.0123456789abcdef.AQ", null)]
    [InlineData("Staging", null, "widen")]
    [InlineData("Staging", "v1.0123456789abcdef.AQ", "none")]
    [InlineData("Staging", "v1.0123456789abcdef.AQ", "everything")]
    [InlineData(null, "v2.0123456789abcdef.AQ", "widen")]
    public void should_refuse_to_canonicalize(string? rehearsal, string? overrides, string? permission)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://backend.example/orders");
        request.Headers.Add(Headers.Principal, "cHJpbmNpcGFs");
        request.Headers.Add(Headers.PrincipalId, "u");
        request.Headers.Add(Headers.PrincipalName, "n");
        if (rehearsal is not null) request.Headers.TryAddWithoutValidation(Headers.Rehearsal, rehearsal);
        if (overrides is not null) request.Headers.TryAddWithoutValidation(Headers.AvailabilityOverrides, overrides);
        if (permission is not null) request.Headers.TryAddWithoutValidation(Headers.AvailabilityOverridePermission, permission);

        var accepted = ForwardedIdentityCanonicalInput.TryCreate(request, "arc-test", "k1", "1700000000", "AAAA", out _, out _, out var refusal);

        accepted.ShouldBeFalse();
        refusal.ShouldEqual(ForwardedIdentityRefusal.InvalidRehearsal);
    }

    [Fact]
    public void should_keep_signing_v1_without_any()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://backend.example/orders");
        request.Headers.Add(Headers.Principal, "cHJpbmNpcGFs");
        request.Headers.Add(Headers.PrincipalId, "u");
        request.Headers.Add(Headers.PrincipalName, "n");

        ForwardedIdentityCanonicalInput.TryCreate(request, "arc-test", "k1", "1700000000", "AAAA", out _, out var version, out _).ShouldBeTrue();

        version.ShouldEqual("v1");
    }
}
