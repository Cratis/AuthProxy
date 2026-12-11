// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalHeaders;

public class when_applying_to_a_forwarded_request
{
    const string Overrides = "v1.0123456789abcdef.BQ";

    [Theory]
    [InlineData("Staging", OverridePermission.Widen, "Staging", Overrides, "widen")]
    [InlineData("Staging", OverridePermission.Narrow, "Staging", Overrides, "narrow")]
    [InlineData("Staging", OverridePermission.None, "Staging", null, null)]
    [InlineData(null, OverridePermission.Narrow, null, Overrides, "narrow")]
    public void should_write_only_what_was_resolved(string? rehearsal, OverridePermission permission, string? expectedRehearsal, string? expectedOverrides, string? expectedPermission)
    {
        using var request = new HttpRequestMessage();
        request.Headers.TryAddWithoutValidation(Headers.Principal, "cHJpbmNpcGFs");
        request.Headers.TryAddWithoutValidation(Headers.Rehearsal, "left-over");
        request.Headers.TryAddWithoutValidation(Headers.Branch, "left-over");

        RehearsalHeaders.Apply(request.Headers, new(rehearsal, Overrides, permission));

        Value(request, Headers.Rehearsal).ShouldEqual(expectedRehearsal);
        Value(request, Headers.AvailabilityOverrides).ShouldEqual(expectedOverrides);
        Value(request, Headers.AvailabilityOverridePermission).ShouldEqual(expectedPermission);
        request.Headers.Contains(Headers.Branch).ShouldBeFalse();
    }

    [Fact]
    public void should_write_nothing_without_an_identity_to_sign_it_with()
    {
        using var request = new HttpRequestMessage();
        request.Headers.TryAddWithoutValidation(Headers.Rehearsal, "left-over");

        RehearsalHeaders.Apply(request.Headers, new("Staging", Overrides, OverridePermission.Widen));

        RehearsalHeaders.Names.Any(request.Headers.Contains).ShouldBeFalse();
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("v1", true)]
    [InlineData("v2", false)]
    public void should_forward_only_to_a_service_whose_proof_covers_them(string? version, bool forwarded) =>
        RehearsalHeaders.AreForwardedTo(new C.Service { ForwardedIdentity = version is null ? null : new C.ForwardedIdentitySigning { Version = version } }).ShouldEqual(forwarded);

    static string? Value(HttpRequestMessage request, string name) =>
        request.Headers.TryGetValues(name, out var values) ? values.Single() : null;
}
