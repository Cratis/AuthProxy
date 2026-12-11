// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentityCanonicalInput;

/// <summary>
/// The v3 proof is v1 with its own domain line and the rehearsal, overrides and override permission covered. This is
/// Arc's published v3 vector (Source/DotNET/Specs.Shared/ForwardedIdentityForSpecs.cs): the v1 vector request in the
/// rehearsal Staging, with overrides and the narrow permission, reproduced byte for byte and MAC for MAC.
/// </summary>
public class when_reproducing_the_rehearsal_vector : given.the_published_vector
{
    const string Overrides = "v1.0123456789abcdef.AQ";
    const string V3Mac = "sdCF7UST8_3nrcWko861IZSh0KWPNrCVyD8xTkJRD70";
    const string V3Canonical = "Cratis.AuthProxy.ForwardedIdentity.v3\n8:arc-test\n2:k1\n10:1700000000\n43:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n4:POST\n11:/base/a%2Fb\n1:6\n41:x-cratis-availability-override-permission\n6:narrow\n31:x-cratis-availability-overrides\n22:" + Overrides + "\n18:x-cratis-rehearsal\n7:Staging\n21:x-ms-client-principal\n112:" + Principal + "\n24:x-ms-client-principal-id\n1:u\n26:x-ms-client-principal-name\n1:n\n";

    string _version;

    void Establish()
    {
        request.Headers.Add(Headers.Rehearsal, "Staging");
        request.Headers.Add(Headers.AvailabilityOverrides, Overrides);
        request.Headers.Add(Headers.AvailabilityOverridePermission, "narrow");
    }

    void Because()
    {
        accepted = ForwardedIdentityCanonicalInput.TryCreate(request, "arc-test", "k1", "1700000000", NonceA, out canonical, out _version, out refusal);
        mac = ForwardedIdentityEnvelope.Mac(key, canonical);
    }

    [Fact] void should_accept_the_request() => accepted.ShouldBeTrue();
    [Fact] void should_sign_it_as_v3() => _version.ShouldEqual("v3");
    [Fact] void should_match_the_exact_canonical_bytes() => CanonicalText().ShouldEqual(V3Canonical);
    [Fact] void should_match_the_published_mac() => mac.ShouldEqual(V3Mac);
    [Fact] void should_match_the_complete_envelope() => ForwardedIdentityEnvelope.Format(_version, "k1", "1700000000", NonceA, mac).ShouldEqual($"v3.k1.1700000000.{NonceA}.{V3Mac}");
}
