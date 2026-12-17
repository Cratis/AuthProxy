// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace Cratis.AuthProxy.ForwardedIdentity.for_V2;

/// <summary>
/// Specifies v2 verification while the receiver overlaps a retiring key and its replacement.
/// </summary>
public class when_verifying_during_key_rotation : Specification
{
    HttpRequestMessage _oldProof;
    HttpRequestMessage _newProof;
    BrowserProofVerifier _duringOverlap;
    BrowserProofVerifier _afterRemoval;
    bool _oldAcceptedDuringOverlap;
    bool _newAcceptedDuringOverlap;
    bool _oldAcceptedAfterRemoval;
    bool _newAcceptedAfterRemoval;

    void Establish()
    {
        using var fixture = new BrowserSessionFixture();
        using var signer = fixture.Signer;
        using var oldKey = ECDsa.Create();
        oldKey.ImportPkcs8PrivateKey(Convert.FromBase64String(fixture.Settings.PrivateKeyPkcs8Base64), out _);
        var oldKeyId = fixture.Settings.KeyId;
        var target = when_signing_with_explicit_trusted_context.Target();
        _oldProof = fixture.Request();
        Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, signer.Sign(_oldProof, target));

        using var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        const string newKeyId = "key-2";
        fixture.Settings.KeyId = newKeyId;
        fixture.Settings.PrivateKeyPkcs8Base64 = Convert.ToBase64String(newKey.ExportPkcs8PrivateKey());
        _newProof = fixture.Request();
        Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, signer.Sign(_newProof, target));

        var now = DateTimeOffset.UtcNow;
        var remainingKeys = new Dictionary<string, byte[]>(StringComparer.Ordinal) { [newKeyId] = newKey.ExportSubjectPublicKeyInfo() };
        var overlappingKeys = new Dictionary<string, byte[]>(remainingKeys, StringComparer.Ordinal) { [oldKeyId] = oldKey.ExportSubjectPublicKeyInfo() };
        _duringOverlap = new(fixture.Settings.Audience, fixture.Settings.TenantHeader, overlappingKeys, now);

        // Verify the same fresh proofs against the reduced set without carrying over replay state.
        _afterRemoval = new(fixture.Settings.Audience, fixture.Settings.TenantHeader, remainingKeys, now);
    }

    void Because()
    {
        _oldAcceptedDuringOverlap = _duringOverlap.Accept(_oldProof);
        _newAcceptedDuringOverlap = _duringOverlap.Accept(_newProof);
        _oldAcceptedAfterRemoval = _afterRemoval.Accept(_oldProof);
        _newAcceptedAfterRemoval = _afterRemoval.Accept(_newProof);
    }

    void Destroy()
    {
        _oldProof?.Dispose();
        _newProof?.Dispose();
    }

    [Fact] void should_accept_the_retiring_key_during_overlap() => _oldAcceptedDuringOverlap.ShouldBeTrue();
    [Fact] void should_accept_the_replacement_key_during_overlap() => _newAcceptedDuringOverlap.ShouldBeTrue();
    [Fact] void should_refuse_the_retiring_key_after_removal() => _oldAcceptedAfterRemoval.ShouldBeFalse();
    [Fact] void should_keep_accepting_the_replacement_key_after_removal() => _newAcceptedAfterRemoval.ShouldBeTrue();
}
