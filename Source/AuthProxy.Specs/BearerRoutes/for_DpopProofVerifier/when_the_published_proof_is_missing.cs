// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;
using Cratis.AuthProxy.Vectors;

namespace Cratis.AuthProxy.BearerRoutes.for_DpopProofVerifier;

public class when_the_published_proof_is_missing : given_a_dpop_gate
{
    internal const string VectorPath = "identity-dpop-v1/missing-proof.json";

    [Fact]
    public async Task should_challenge_without_forwarding()
    {
        var vector = PublishedIdentityBundle.Read(VectorPath);
        var given = vector.GetProperty("given");
        var expected = vector.GetProperty("then");
        Assert.Equal(JsonValueKind.Null, given.GetProperty("proof").ValueKind);
        var request = Request(scheme: given.GetProperty("authorization_scheme").GetString()!);
        request.Request.Headers.Remove("DPoP");

        await Gate.InvokeAsync(request);

        Refused(request, expected.GetProperty("http_status").GetInt32(), expected.GetProperty("error").GetString());
        var challenge = request.Response.Headers.WWWAuthenticate.ToString();
        Assert.StartsWith(expected.GetProperty("challenge_scheme").GetString() + " ", challenge, StringComparison.Ordinal);
        Assert.Contains($"algs=\"{expected.GetProperty("algs").GetString()}\"", challenge, StringComparison.Ordinal);
        Assert.False(expected.GetProperty("forwarded").GetBoolean());
        Store.Count.ShouldEqual(0);
    }
}
