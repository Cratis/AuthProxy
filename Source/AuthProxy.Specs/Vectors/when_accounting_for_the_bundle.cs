// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;
using Cratis.AuthProxy.BearerRoutes.for_DpopProofVerifier;
using Cratis.AuthProxy.ForwardedIdentity.for_V2;

namespace Cratis.AuthProxy.Vectors;

public class when_accounting_for_the_bundle : Specification
{
    const string ForwardedIdentityFolder = "arc-forwarded-identity-v2";
    static readonly JsonSerializerOptions _json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    static readonly Lazy<Ownership> _ownership = new(() => JsonSerializer.Deserialize<Ownership>(
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Vectors", "identity-contract-vector-ownership.json")), _json)!);

    [Fact]
    void should_account_for_every_manifest_member_exactly_once()
    {
        var ownership = _ownership.Value;
        const string mcp = PublishedAuthorizationVectors.McpFile;
        Assert.Equal(PublishedIdentityBundle.Version, ownership.Version);
        Assert.Equal(new[] { mcp, $"{PublishedAuthorizationVectors.OverlayFolder}/{mcp}" }, ownership.GatewayMcpFiles);
        var paths = ownership.SupportFiles
            .Concat(ownership.GatewayMcpFiles)
            .Concat(ownership.AggregateFiles.Select(file => file.Path))
            .Concat(ownership.SingleCaseFolders.SelectMany(folder => MembersIn(folder.Folder)))
            .Concat(MembersIn(ForwardedIdentityFolder));
        Assert.Equal(PublishedIdentityBundle.Paths.Order(StringComparer.Ordinal), paths.Order(StringComparer.Ordinal));
    }

    [Fact]
    void should_account_for_aggregate_cases_without_stale_indices()
    {
        foreach (var file in _ownership.Value.AggregateFiles)
        {
            var cases = PublishedIdentityBundle.Read(file.Path).GetProperty("given").GetProperty("vectors");
            Assert.Equal(file.CaseCount, cases.GetArrayLength());
            Assert.Equal(file.Gaps.Length, file.Gaps.Distinct().Count());
            Assert.All(file.Gaps, index => Assert.InRange(index, 0, cases.GetArrayLength() - 1));
            Assert.False(string.IsNullOrWhiteSpace(file.External));
            if (file.Gaps.Length != 0) Assert.False(string.IsNullOrWhiteSpace(file.Gap));
        }
    }

    [Fact]
    void should_identify_each_standalone_case_and_its_disposition()
    {
        var executed = new List<string>();
        foreach (var folder in _ownership.Value.SingleCaseFolders)
        {
            var cases = MembersIn(folder.Folder).Select(Path.GetFileNameWithoutExtension).ToArray();
            Assert.Equal(folder.FileCount, cases.Length);
            Assert.Contains(folder.DefaultStatus, new[] { "gap", "external" });
            Assert.False(string.IsNullOrWhiteSpace(folder.Reason));
            var external = folder.ExternalIds ?? [];
            var gaps = folder.GapIds ?? [];
            var replayed = folder.ExecutedIds ?? [];
            if (external.Length != 0) Assert.False(string.IsNullOrWhiteSpace(folder.ExternalReason));
            if (gaps.Length != 0) Assert.False(string.IsNullOrWhiteSpace(folder.GapReason));
            var exceptions = external.Concat(gaps).Concat(replayed).ToArray();
            Assert.Equal(exceptions.Length, exceptions.Distinct(StringComparer.Ordinal).Count());
            Assert.All(exceptions, id => Assert.Contains(id, cases));
            executed.AddRange(replayed.Select(id => $"{folder.Folder}/{id}.json"));
        }

        Assert.Equal(when_the_published_proof_is_missing.VectorPath, Assert.Single(executed));
    }

    [Fact]
    void should_match_the_forwarded_identity_inputs_and_outcomes_exercised_by_the_arc_fixture_specs()
    {
        using var fixture = V2Vector.Load();
        var cases = fixture.RootElement.GetProperty("cases").EnumerateArray().ToArray();
        var paths = cases.Select(vector => $"{ForwardedIdentityFolder}/{vector.GetProperty("name").GetString()}.json").ToArray();
        Assert.Equal(220, paths.Length);
        Assert.Equal(paths.Order(StringComparer.Ordinal), MembersIn(ForwardedIdentityFolder).Order(StringComparer.Ordinal));
        foreach (var (vector, path) in cases.Zip(paths))
        {
            var published = PublishedIdentityBundle.Read(path);
            Match(path, vector.GetProperty("name"), published.GetProperty("name"));
            Match(path, vector.GetProperty("inputs"), published.GetProperty("given").GetProperty("inputs"));
            Match(path, vector.GetProperty("envelope"), published.GetProperty("when").GetProperty("envelope"));
            Match(path, vector.GetProperty("signingInput"), published.GetProperty("when").GetProperty("signingInput"));
            Match(path, vector.GetProperty("expected").GetProperty("result"), published.GetProperty("then").GetProperty("outcome"));
            Match(path, vector.GetProperty("expected").GetProperty("reason"), published.GetProperty("then").GetProperty("reason"));
        }
    }

    static IEnumerable<string> MembersIn(string folder) => PublishedIdentityBundle.Paths.Where(path => path.StartsWith(folder + "/", StringComparison.Ordinal));

    static void Match(string path, JsonElement source, JsonElement published) => Assert.True(JsonElement.DeepEquals(source, published), $"Forwarded identity case differs: {path}.");

    sealed record Ownership(string Version, string[] SupportFiles, string[] GatewayMcpFiles, AggregateFile[] AggregateFiles, SingleCaseFolder[] SingleCaseFolders);

    sealed record AggregateFile(string Path, int CaseCount, int[] Gaps, string? Gap, string External);

    sealed record SingleCaseFolder(string Folder, int FileCount, string DefaultStatus, string Reason, string[]? ExternalIds, string? ExternalReason, string[]? GapIds, string? GapReason, string[]? ExecutedIds);
}
