// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Vectors;

public static class PublishedAuthorizationVectors
{
    public const string BaseVersion = "2.0.0";
    public const string OverlayVersion = "2.1.0";
    internal const string BaseFolder = "arc-mcp-authorization-v1";
    internal const string OverlayFolder = "arc-mcp-authorization-v1-overlay-2.1.0";
    internal const string McpFile = $"{BaseFolder}/profiles-and-discovery.json";
    internal const string CatalogFile = "arc-scope-catalog-v1/catalog-and-policy.json";

    const string BaseManifest = $"{BaseFolder}/manifest.json";
    static readonly Lazy<CaseSet> _baseCases = new(LoadBase);
    static readonly Lazy<CaseSet> _overlayCases = new(LoadOverlay);

    public static JsonElement Manifest => _baseCases.Value.Manifest;

    public static IEnumerable<TheoryDataRow<string>> Cases => _baseCases.Value.Mcp.Keys.Select(id => new TheoryDataRow<string>(id));

    public static IEnumerable<TheoryDataRow<string, string>> GatewayCases => new[] { BaseVersion, OverlayVersion }
        .SelectMany(version => CaseIds(version)
            .Where(id => !PublishedVectorOwnership.NotApplicable.ContainsKey(id))
            .Select(id => new TheoryDataRow<string, string>(version, id)));

    internal static IReadOnlyCollection<string> CatalogIds => _overlayCases.Value.CatalogIds;

    public static IEnumerable<string> CaseIds(string version) => ForVersion(version).Mcp.Keys;

    public static JsonElement Case(string id, string version = BaseVersion) => ForVersion(version).Mcp[id];

    static CaseSet ForVersion(string version) => version switch
    {
        BaseVersion => _baseCases.Value,
        OverlayVersion => _overlayCases.Value,
        _ => throw new ArgumentOutOfRangeException(nameof(version)),
    };

    static CaseSet LoadBase()
    {
        const string profileFile = "profiles-and-discovery.json";
        var manifest = ReadManifest(BaseManifest, BaseVersion, 1);
        var files = ReadFiles(BaseFolder, manifest);
        var vectors = files[profileFile];
        Assert.Single(files);
        var cases = manifest.GetProperty("cases").EnumerateArray().ToArray();
        Assert.Equal(48, manifest.GetProperty("caseCount").GetInt32());
        Assert.Equal(48, cases.Length);
        Assert.Equal(48, vectors.GetArrayLength());
        Assert.All(cases, entry => Assert.Equal(profileFile, entry.GetProperty("file").GetString()));
        Assert.Equal(Enumerable.Range(0, cases.Length), cases.Select(Index).Order());
        return new(manifest, cases.ToDictionary(Id, entry => vectors[Index(entry)], StringComparer.Ordinal), []);
    }

    static CaseSet LoadOverlay()
    {
        var manifest = ReadManifest($"{OverlayFolder}/manifest.json", OverlayVersion, 2);
        var inherits = manifest.GetProperty("inherits");
        Assert.Equal(BaseVersion, inherits.GetProperty("version").GetString());
        Assert.Equal(PublishedIdentityBundle.Digest(BaseManifest), inherits.GetProperty("sha256").GetString());
        var files = ReadFiles(OverlayFolder, manifest);
        var ids = manifest.GetProperty("caseIds").EnumerateObject().ToDictionary(file => file.Name, file => file.Value, StringComparer.Ordinal);
        Assert.Equal([McpFile, CatalogFile], files.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(files.Keys.Order(StringComparer.Ordinal), ids.Keys.Order(StringComparer.Ordinal));
        var mcp = CasesInFile(ids[McpFile], files[McpFile]);
        var catalog = CasesInFile(ids[CatalogFile], files[CatalogFile]);
        var all = mcp.Keys.Concat(catalog.Keys).ToArray();
        Assert.Equal(57, manifest.GetProperty("caseCount").GetInt32());
        Assert.Equal(57, all.Length);
        Assert.Equal(all.Length, all.Distinct(StringComparer.Ordinal).Count());
        return new(manifest, mcp, catalog.Keys);
    }

    static JsonElement ReadManifest(string path, string version, int schema)
    {
        var manifest = PublishedIdentityBundle.Read(path);
        Assert.Equal(schema, manifest.GetProperty("schema").GetInt32());
        Assert.Equal(version, manifest.GetProperty("version").GetString());
        Assert.Equal("arc-mcp-authorization", manifest.GetProperty("spec").GetString());
        Assert.Equal(1, manifest.GetProperty("contractVersion").GetInt32());
        return manifest;
    }

    static Dictionary<string, JsonElement> ReadFiles(string folder, JsonElement manifest) => manifest.GetProperty("files").EnumerateArray()
        .ToDictionary(file => file.GetProperty("path").GetString()!, file => ReadVectors(folder, file), StringComparer.Ordinal);

    static JsonElement ReadVectors(string folder, JsonElement file)
    {
        var path = $"{folder}/{file.GetProperty("path").GetString()}";
        Assert.Equal(file.GetProperty("sha256").GetString(), PublishedIdentityBundle.Digest(path));
        return PublishedIdentityBundle.Read(path).GetProperty("given").GetProperty("vectors");
    }

    static Dictionary<string, JsonElement> CasesInFile(JsonElement ids, JsonElement vectors)
    {
        Assert.Equal(ids.GetArrayLength(), vectors.GetArrayLength());
        return ids.EnumerateArray().Select((id, index) => (Id: id.GetString()!, Vector: vectors[index]))
            .ToDictionary(entry => entry.Id, entry => entry.Vector, StringComparer.Ordinal);
    }

    static string Id(JsonElement entry) => entry.GetProperty("id").GetString()!;

    static int Index(JsonElement entry) => entry.GetProperty("index").GetInt32();

    sealed record CaseSet(JsonElement Manifest, Dictionary<string, JsonElement> Mcp, IReadOnlyCollection<string> CatalogIds);
}
