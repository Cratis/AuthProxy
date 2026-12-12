// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Logging.Abstractions;

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentitySigner;

public class when_signing_a_request_in_a_rehearsal : Specification
{
    HttpRequestMessage _request;
    ForwardedIdentitySigner _signer;
    ForwardedIdentitySigningOutcome _outcome;

    void Establish()
    {
        var signing = new C.ForwardedIdentitySigning { Audience = "backend", KeyId = "k1", SecretBase64 = Convert.ToBase64String(Enumerable.Range(0, 32).Select(value => (byte)(value + 7)).ToArray()) };
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["app"] = new() { ForwardedIdentity = signing } } });
        _signer = new(monitor, TimeProvider.System, NullLogger<ForwardedIdentitySigner>.Instance);
        _request = new(HttpMethod.Get, "https://backend.example/orders");
        _request.Headers.Add(Headers.Principal, "cHJpbmNpcGFs");
        _request.Headers.Add(Headers.PrincipalId, "u");
        _request.Headers.Add(Headers.PrincipalName, "n");
        _request.Headers.Add(Headers.Rehearsal, "Staging");
    }

    void Because() => _outcome = _signer.Sign(_request, new(ForwardedIdentityFlow.ProxiedRequest, "app"));

    [Fact] void should_sign() => _outcome.ShouldEqual(ForwardedIdentitySigningOutcome.SignatureCreated);
    [Fact] void should_sign_with_the_proof_covering_the_rehearsal() => _request.Headers.GetValues(Headers.ForwardedIdentitySignature).Single().StartsWith("v3.k1.", StringComparison.Ordinal).ShouldBeTrue();

    void Destroy()
    {
        _request.Dispose();
        _signer.Dispose();
    }
}
