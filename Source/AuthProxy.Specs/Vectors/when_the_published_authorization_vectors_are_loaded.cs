// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Encodings.Web;
using System.Text.Json;

namespace Cratis.AuthProxy.Vectors;

public class when_the_published_authorization_vectors_are_loaded : Specification
{
    static readonly JsonSerializerOptions _compactJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    [Fact]
    void should_load_both_published_mcp_versions_from_the_pinned_bundle()
    {
        PublishedIdentityBundle.Manifest.GetProperty("version").GetString().ShouldEqual(PublishedIdentityBundle.Version);
        PublishedAuthorizationVectors.CaseIds(PublishedAuthorizationVectors.BaseVersion).Count().ShouldEqual(48);
        PublishedAuthorizationVectors.CaseIds(PublishedAuthorizationVectors.OverlayVersion).Count().ShouldEqual(48);
        PublishedAuthorizationVectors.CatalogIds.Count.ShouldEqual(9);
    }

    [Theory]
    [MemberData(nameof(PublishedAuthorizationVectors.Cases), MemberType = typeof(PublishedAuthorizationVectors))]
    public void should_match_each_base_case_hash(string id)
    {
        var entry = PublishedAuthorizationVectors.Manifest.GetProperty("cases").EnumerateArray().Single(_ => _.GetProperty("id").GetString() == id);

        // Preserve insertion order and literal Unicode, matching JSON.stringify in the upstream packager.
        var bytes = JsonSerializer.SerializeToUtf8Bytes(PublishedAuthorizationVectors.Case(id), _compactJson);
        Assert.True(PublishedIdentityBundle.Hash(bytes) == entry.GetProperty("sha256").GetString(), $"Published vector hash mismatch: {id}.");
    }
}
