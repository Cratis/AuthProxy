// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;
using Cratis.Specifications;

namespace Cratis.AuthProxy.Security.for_BearerRoutes;

/// <summary>
/// A matching audience is sufficient unless the bearer route requires a token issued to only one audience.
/// </summary>
public class when_requiring_a_single_token_audience
{
    [Theory]
    [InlineData(true, true, HttpStatusCode.Unauthorized)]
    [InlineData(true, false, HttpStatusCode.OK)]
    [InlineData(false, true, HttpStatusCode.OK)]
    public async Task should_enforce_the_routes_audience_policy(bool requireSingleAudience, bool hasMultipleAudiences, HttpStatusCode expected)
    {
        const string path = $"{BearerRouteHarness.RoutePrefix}/tools";
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = new AudiencePolicyHarness(requireSingleAudience);
        using var client = harness.CreateBearerClient();
        var token = hasMultipleAudiences
            ? harness.Issuer.TokenShaped(descriptor =>
            {
                descriptor.Audience = null;
                descriptor.Claims["aud"] = new[] { BearerRouteHarness.Audience, "another-api" };
            })
            : harness.Issuer.Token();
        using var request = BearerRouteHarness.WithToken(HttpMethod.Get, path, token);

        using var response = await client.SendAsync(request, cancellationToken);

        response.StatusCode.ShouldEqual(expected);
        if (expected == HttpStatusCode.Unauthorized)
        {
            harness.Origin.Received.ShouldBeEmpty();
            response.Headers.WwwAuthenticate.ToString().ShouldEqual($"Bearer error=\"invalid_token\", resource_metadata=\"{BearerRouteHarness.ResourceMetadataUrl}\"");
            var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken);
            body.GetProperty("error").GetString().ShouldEqual("unauthorized");
        }
        else
        {
            harness.Origin.ReceivedAnythingFor(path).ShouldBeTrue();
        }
    }

    sealed class AudiencePolicyHarness(bool requireSingleAudience) : BearerRouteHarness
    {
        protected override void AddSettings(IDictionary<string, string?> settings)
        {
            if (requireSingleAudience)
            {
                settings[$"{C.AuthProxy.SectionKey}:Services:app:BearerRoutes:0:RequireSingleAudience"] = "true";
            }
        }
    }
}
