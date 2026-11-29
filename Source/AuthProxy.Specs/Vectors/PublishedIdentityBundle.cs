// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace Cratis.AuthProxy.Vectors;

static class PublishedIdentityBundle
{
    public const string Name = "identity-contract-vectors";
    public const string Version = "1.0.0";

    static readonly Lazy<Bundle> _bundle = new(Load);

    public static JsonElement Manifest => _bundle.Value.Manifest;

    public static IReadOnlyCollection<string> Paths => _bundle.Value.Paths;

    public static JsonElement Read(string path) => Parse(_bundle.Value.Members[path]);

    public static string Digest(string path) => Hash(_bundle.Value.Members[path]);

    public static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    static Bundle Load()
    {
        const string tag = $"vectors/{Name}/v{Version}";
        const string file = $"{Name}-{Version}.tar.gz";
        var directory = Path.Combine(AppContext.BaseDirectory, "Vectors");
        var pin = Parse(File.ReadAllBytes(Path.Combine(directory, $"{Name}.pin.json")));
        Assert.Equal(1, pin.GetProperty("schema").GetInt32());
        Assert.Equal(Name, pin.GetProperty("bundle").GetString());
        Assert.Equal(Version, pin.GetProperty("version").GetString());
        Assert.Equal(tag, pin.GetProperty("tag").GetString());
        Assert.Equal($"https://github.com/Cratis/Identity/releases/download/{tag}/{file}", pin.GetProperty("archiveUrl").GetString());
        var archive = File.ReadAllBytes(Path.Combine(directory, file));
        Assert.Equal(pin.GetProperty("archiveSha256").GetString(), Hash(archive));
        var members = ReadArchive(archive);
        Assert.Equal(pin.GetProperty("manifestSha256").GetString(), Hash(members["manifest.json"]));
        var manifest = Parse(members["manifest.json"]);
        return new(manifest, members, VerifyInventory(manifest, members));
    }

    static Dictionary<string, byte[]> ReadArchive(byte[] archive)
    {
        using var bytes = new MemoryStream(archive, writable: false);
        using var gzip = new GZipStream(bytes, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        var members = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        while (tar.GetNextEntry() is { } entry)
        {
            Assert.True(entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile, $"Unexpected tar entry type: {entry.Name}.");
            using var data = new MemoryStream();
            entry.DataStream!.CopyTo(data);
            Assert.True(members.TryAdd(entry.Name, data.ToArray()), $"Duplicate tar member: {entry.Name}.");
        }
        return members;
    }

    static string[] VerifyInventory(JsonElement manifest, Dictionary<string, byte[]> members)
    {
        Assert.Equal(1, manifest.GetProperty("schema").GetInt32());
        Assert.Equal(Name, manifest.GetProperty("bundle").GetString());
        Assert.Equal(Version, manifest.GetProperty("version").GetString());
        var files = manifest.GetProperty("files").EnumerateArray().ToArray();
        Assert.Equal(363, manifest.GetProperty("fileCount").GetInt32());
        Assert.Equal(363, files.Length);
        foreach (var file in files)
        {
            var path = file.GetProperty("path").GetString()!;
            Assert.True(members.TryGetValue(path, out var bytes), $"Missing tar member: {path}.");
            Assert.True(file.GetProperty("sha256").GetString() == Hash(bytes), $"Published member hash mismatch: {path}.");
        }

        var paths = files.Select(file => file.GetProperty("path").GetString()!).ToArray();
        string[] rootSupport = ["manifest.json", "CHANGELOG.md", $"baselines/v{Version}.json"];
        Assert.Equal(members.Keys.Order(StringComparer.Ordinal), paths.Concat(rootSupport).Order(StringComparer.Ordinal));
        return paths;
    }

    static JsonElement Parse(byte[] bytes)
    {
        using var document = JsonDocument.Parse(bytes);
        return document.RootElement.Clone();
    }

    sealed record Bundle(JsonElement Manifest, Dictionary<string, byte[]> Members, IReadOnlyCollection<string> Paths);
}
