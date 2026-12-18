// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Security.for_V2.given;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;

namespace Cratis.AuthProxy.Security.for_BearerRoutes;

public class when_the_proof_covers_a_different_rehearsal
{
    [Fact]
    public async Task should_refuse_at_the_signed_transport_and_not_contact_the_backend()
    {
        using var gate = new OAuthGrantGate();
        var settings = new C.ForwardedIdentitySigning
        {
            Version = "v1", Audience = "backend", KeyId = "key", SecretBase64 = Convert.ToBase64String(new byte[32]),
        };
        using var signer = new ForwardedIdentitySigner(gate.Options, TimeProvider.System, NullLogger<ForwardedIdentitySigner>.Instance);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://backend.example.test/api/resource");
        request.Options.Set(ForwardedIdentitySigningTarget.OptionsKey, new(ForwardedIdentityFlow.BearerRoute, "app"));
        request.Options.Set(ForwardedIdentitySigningSnapshot.OptionsKey, new(settings, "preview"));
        request.Headers.Add(Headers.Principal, "principal");
        request.Headers.Add(Headers.PrincipalId, "person");
        request.Headers.Add(Headers.PrincipalName, "person");
        request.Headers.Add(Headers.Rehearsal, "preview");

        // Sign with the correct key and a valid v3 envelope, but bind the MAC to the wrong rehearsal.
        var substitutedSigner = Substitute.For<IForwardedIdentitySigner>();
        substitutedSigner.Sign(request, Arg.Any<ForwardedIdentitySigningTarget>()).Returns(call =>
        {
            request.Headers.Remove(Headers.Rehearsal);
            request.Headers.Add(Headers.Rehearsal, "another-preview");
            var result = signer.Sign(request, call.Arg<ForwardedIdentitySigningTarget>());
            Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, result);
            request.Headers.Remove(Headers.Rehearsal);
            request.Headers.Add(Headers.Rehearsal, "preview");
            return result;
        });
        var backend = new Backend();
        using var transport = new HttpMessageInvoker(new ForwardedIdentitySigningHandler(substitutedSigner, NullLogger.Instance) { InnerHandler = backend });

        var failure = await Record.ExceptionAsync(() => transport.SendAsync(request, CancellationToken.None));

        Assert.Equal(0, backend.Calls);
        Assert.IsType<ForwardedIdentityCouldNotBeSigned>(failure);
    }

    sealed class Backend : HttpMessageHandler
    {
        internal int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
