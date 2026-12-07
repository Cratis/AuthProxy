// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.BearerRoutes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Cratis.AuthProxy.Security.for_BearerIssuerMetadata;

public class when_an_issuer_document_is_not_directly_available
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task should_not_follow_document_redirects(bool redirectMetadata)
    {
        var transport = new DocumentResponses(redirectMetadata);
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.AddBearerRoutes();
        await using var app = builder.Build();
        app.MapGet("/metadata", transport.Metadata);
        app.MapGet("/keys", transport.Keys);
        app.MapGet("/alternate", transport.Alternate);
        var cancellationToken = TestContext.Current.CancellationToken;
        await app.StartAsync(cancellationToken);
        transport.Origin = app.Urls.Single();
        var issuer = new ResolvedBearerIssuer(transport.Origin, $"{transport.Origin}/metadata", ["at+jwt"], RequireHttps: false);

        var keys = await app.Services.GetRequiredService<IBearerIssuerMetadata>().GetSigningKeys(issuer, cancellationToken);

        Assert.Null(keys);
        Assert.Equal(1, transport.MetadataRequests);
        Assert.Equal(redirectMetadata ? 0 : 1, transport.KeyRequests);
        Assert.Equal(0, transport.AlternateRequests);
    }

    sealed class DocumentResponses(bool redirectMetadata)
    {
        int _metadataRequests;
        int _keyRequests;
        int _alternateRequests;

        internal string Origin { get; set; } = string.Empty;
        internal int MetadataRequests => Volatile.Read(ref _metadataRequests);
        internal int KeyRequests => Volatile.Read(ref _keyRequests);
        internal int AlternateRequests => Volatile.Read(ref _alternateRequests);

        internal IResult Metadata()
        {
            Interlocked.Increment(ref _metadataRequests);
            return redirectMetadata
                ? Results.Redirect("/alternate")
                : Results.Json(new { issuer = Origin, jwks_uri = $"{Origin}/keys" });
        }

        internal IResult Keys()
        {
            Interlocked.Increment(ref _keyRequests);
            return Results.Redirect("/alternate");
        }

        internal IResult Alternate()
        {
            Interlocked.Increment(ref _alternateRequests);
            return Results.Ok();
        }
    }
}
