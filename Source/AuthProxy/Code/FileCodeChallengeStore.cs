// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.Code;

/// <summary>
/// Keeps code sign-in state as small files in a directory, which is meant to be a mounted volume.
/// </summary>
/// <remarks>
/// Updates hold a separate, stable file lock through atomic replacement, so a code is consumed at most once and
/// attempts are counted exactly even with concurrent requests or replicas sharing the volume.
/// </remarks>
/// <param name="path">The directory holding the state.</param>
/// <param name="timeProvider">The clock.</param>
public sealed class FileCodeChallengeStore(string path, TimeProvider timeProvider) : ICodeChallengeStore
{
    const int LockAttempts = 100;
    static readonly JsonSerializerOptions _readOptions = new()
    {
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
    };
    static readonly TimeSpan _lockDelay = TimeSpan.FromMilliseconds(20);
    static readonly TimeSpan _sweepInterval = TimeSpan.FromMinutes(1);
    static readonly TimeSpan _retention = TimeSpan.FromHours(2);

    /// <summary>
    /// Without a configured upper bound, no timestamped counter can be safely swept.
    /// </summary>
    readonly TimeSpan _counterRetention = TimeSpan.MaxValue;
    readonly Lock _sweepLock = new();
    DateTimeOffset _lastSweep = DateTimeOffset.MinValue;

    /// <summary>
    /// Initializes a store that can sweep counters after the longest configured throttle window.
    /// </summary>
    /// <param name="path">The directory holding the state.</param>
    /// <param name="timeProvider">The clock.</param>
    /// <param name="maximumThrottleWindow">The longest window used by callers sharing the directory.</param>
    internal FileCodeChallengeStore(string path, TimeProvider timeProvider, TimeSpan maximumThrottleWindow)
        : this(path, timeProvider)
    {
        _counterRetention = maximumThrottleWindow > _retention ? maximumThrottleWindow : _retention;
    }

    /// <inheritdoc/>
    public async Task Create(CodeChallenge challenge)
    {
        Directory.CreateDirectory(path);
        await Sweep();
        var file = ChallengePath(challenge.Id);
        await using var lease = await OpenExclusive(LockPath(file)) ?? throw new IOException("The challenge could not be locked.");
        await WriteState(file, lease.Name, challenge, overwrite: false);
    }

    /// <inheritdoc/>
    public async Task<CodeVerification> Verify(string scheme, string id, string code, int maxAttempts)
    {
        if (!IsIdentifier(id))
        {
            return new(CodeVerificationOutcome.Refused);
        }

        var file = ChallengePath(id);
        await using var lease = await OpenExclusive(LockPath(file));
        if (lease is null)
        {
            return new(CodeVerificationOutcome.Refused);
        }

        var challenge = await ReadState<CodeChallenge>(file);
        if (challenge is null || !CanVerify(challenge, scheme, maxAttempts))
        {
            return new(CodeVerificationOutcome.Refused);
        }

        // A challenge made for an address the application does not accept carries no subject and is counted like any other,
        // so a wrong code and a code for an unknown address cannot be told apart.
        if (CodeHash.Matches(challenge.Salt, challenge.Hash, code) && challenge.Subject.Length > 0)
        {
            var used = challenge with { Consumed = true, ExpiresAt = timeProvider.GetUtcNow() };
            await WriteState(file, lease.Name, used);
            return new(CodeVerificationOutcome.Verified, challenge);
        }

        await WriteState(file, lease.Name, challenge with { Attempts = challenge.Attempts + 1 });
        return challenge.Attempts + 1 >= maxAttempts
            ? new(CodeVerificationOutcome.Refused)
            : new(CodeVerificationOutcome.Wrong);
    }

    /// <inheritdoc/>
    public async Task<bool> TryCount(string key, int limit, TimeSpan window)
    {
        Directory.CreateDirectory(path);
        var file = CounterPath(key);
        await using var lease = await OpenExclusive(LockPath(file)) ?? throw new IOException("The request counter could not be locked.");

        var stamps = await ReadState<List<DateTimeOffset>>(file, whenMissing: []);
        var now = timeProvider.GetUtcNow();
        if (stamps is null)
        {
            await WriteState(file, lease.Name, Enumerable.Repeat(now, Math.Max(0, limit)));
            return false;
        }

        stamps.RemoveAll(stamp => stamp <= now - window);
        var allowed = stamps.Count < limit;
        if (allowed)
        {
            stamps.Add(now);
        }

        await WriteState(file, lease.Name, stamps);
        return allowed;
    }

    static bool IsIdentifier(string id) =>
        id.Length is > 0 and <= 128 && id.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_');

    static async Task<T?> ReadState<T>(string file, T? whenMissing = null)
        where T : class
    {
        try
        {
            await using var stream = File.OpenRead(file);
            return await JsonSerializer.DeserializeAsync<T>(stream, _readOptions);
        }
        catch (FileNotFoundException)
        {
            return whenMissing;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    static async Task WriteState<T>(string file, string lockFile, T value, bool overwrite = true)
    {
        // Each lock has one staging slot. The lease protects it, including removal of a previous crash's partial write.
        var temporary = $"{lockFile}.tmp";
        File.Delete(temporary);
        await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            await JsonSerializer.SerializeAsync(stream, value);
            await stream.FlushAsync();
            RandomAccess.FlushToDisk(stream.SafeFileHandle);
        }

        File.Move(temporary, file, overwrite);
    }

    static string LockPath(string file)
    {
        // A fixed number of locks keeps metadata bounded. Never delete a lock file, even when the state is swept.
        var name = Path.GetFileName(file).ToUpperInvariant();
        var bucket = SHA256.HashData(Encoding.UTF8.GetBytes(name))[0];
        return Path.Combine(Path.GetDirectoryName(file)!, $"code-state-{bucket:x2}.lock");
    }

    static FileStream OpenLock(string file) => new(file, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    static async Task<FileStream?> OpenExclusive(string file)
    {
        for (var attempt = 0; attempt < LockAttempts; attempt++)
        {
            try
            {
                return OpenLock(file);
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }
            catch (IOException) when (File.Exists(file))
            {
                await Task.Delay(_lockDelay);
            }
        }

        return null;
    }

    static bool IsPastRetention(string file, DateTimeOffset now) =>
        now - new DateTimeOffset(File.GetLastWriteTimeUtc(file)) > _retention;

    async Task SweepFile(string file, DateTimeOffset now)
    {
        await using var lease = OpenLock(LockPath(file));
        if (!IsPastRetention(file, now))
        {
            return;
        }

        if (Path.GetFileName(file).StartsWith("counter-", StringComparison.Ordinal)
            && !await CanSweepCounter(file, now))
        {
            return;
        }

        File.Delete(file);
    }

    async Task<bool> CanSweepCounter(string file, DateTimeOffset now)
    {
        // TryCount knows the limit and window and can repair unreadable state without reopening the quota.
        var stamps = await ReadState<List<DateTimeOffset>>(file);
        return stamps?.TrueForAll(stamp => now - stamp > _counterRetention) is true;
    }

    bool CanVerify(CodeChallenge challenge, string scheme, int maxAttempts) =>
        !challenge.Consumed
        && challenge.Scheme == scheme
        && challenge.ExpiresAt > timeProvider.GetUtcNow()
        && challenge.Attempts < maxAttempts;

    string ChallengePath(string id) => Path.Combine(path, $"challenge-{id}.json");

    string CounterPath(string key) =>
        Path.Combine(path, $"counter-{Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(key)))}.json");

    async Task Sweep()
    {
        var now = timeProvider.GetUtcNow();
        lock (_sweepLock)
        {
            if (now - _lastSweep < _sweepInterval)
            {
                return;
            }

            _lastSweep = now;
        }

        foreach (var file in Directory.EnumerateFiles(path, "*.json"))
        {
            try
            {
                if (IsPastRetention(file, now))
                {
                    await SweepFile(file, now);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
