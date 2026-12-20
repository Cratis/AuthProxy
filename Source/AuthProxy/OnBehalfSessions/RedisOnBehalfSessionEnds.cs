// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using StackExchange.Redis;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Records shared ends and leases their pending notifications in Redis.</summary>
/// <param name="config">The AuthProxy configuration.</param>
/// <param name="clock">The time source.</param>
/// <param name="protection">Seals pending end records.</param>
/// <param name="logger">The logger.</param>
/// <param name="lease">An explicit claim lease, overriding the one derived from configuration.</param>
/// <param name="monitor">The AuthProxy configuration monitor, used for the notification timeout.</param>
/// <param name="pendingLimit">The maximum number of notifications queued under this prefix.</param>
internal sealed class RedisOnBehalfSessionEnds(
    IOptions<C.AuthProxy> config,
    TimeProvider clock,
    IDataProtectionProvider protection,
    ILogger<RedisOnBehalfSessionEnds> logger,
    TimeSpan? lease = null,
    IOptionsMonitor<C.AuthProxy>? monitor = null,
    int pendingLimit = OnBehalfEndRetryPolicy.SharedPendingLimit) : IOnBehalfSessionEnds, IDisposable
{
    // Line endings inside the Lua scripts do not matter to Redis.
#pragma warning disable MA0136 // Raw String contains an implicit end of line character

    const string PrunePendingScript = """
        local function prune(pending, expiry, now)
            local expired = redis.call('ZRANGEBYSCORE', expiry, '-inf', now, 'LIMIT', 0, 128)
            if #expired > 0 then
                redis.call('ZREM', pending, unpack(expired))
                redis.call('ZREM', expiry, unpack(expired))
            end
        end

        """;

    // Negative markers encode -(reason + 1) until the application acknowledges the notification.
    // A positive marker with a pending payload may have been written by v3.2.0 before acknowledgements were tracked.
    const string RecordScript = PrunePendingScript + """
        prune(KEYS[3], KEYS[4], ARGV[7])
        local marker = redis.call('GET', KEYS[1])
        if marker then
            if tonumber(marker) < 0 or redis.call('EXISTS', KEYS[2]) == 1 then return 3 end
            return 0
        end
        redis.call('SET', KEYS[1], -(tonumber(ARGV[1]) + 1), 'PX', ARGV[2])
        if redis.call('ZCARD', KEYS[3]) >= tonumber(ARGV[8]) then return 4 end
        redis.call('HSET', KEYS[2], 'record', ARGV[3], 'attempts', 0)
        redis.call('PEXPIRE', KEYS[2], ARGV[4])
        redis.call('ZADD', KEYS[3], ARGV[5], ARGV[6])
        redis.call('ZADD', KEYS[4], tonumber(ARGV[7]) + tonumber(ARGV[4]), ARGV[6])
        return 1
        """;

    const string ClaimScript = PrunePendingScript + """
        prune(KEYS[1], KEYS[2], ARGV[1])
        local claimed = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, ARGV[2])
        for _, member in ipairs(claimed) do redis.call('ZADD', KEYS[1], ARGV[3], member) end
        return claimed
        """;

    const string RemoveScript = """
        if ARGV[2] == '1' then
            local marker = tonumber(redis.call('GET', KEYS[3]))
            local ttl = redis.call('PTTL', KEYS[3])
            if marker and marker < 0 and ttl > 0 then redis.call('SET', KEYS[3], -marker - 1, 'PX', ttl) end
        end
        redis.call('ZREM', KEYS[2], ARGV[1])
        redis.call('ZREM', KEYS[4], ARGV[1])
        return redis.call('DEL', KEYS[1])
        """;

    /// <summary>Calculates the same backoff as the local store with the authoritative attempt count, in the same atomic update.</summary>
    const string RescheduleScript = """
        if redis.call('HEXISTS', KEYS[1], 'record') == 0 then return 0 end
        local attempts = redis.call('HINCRBY', KEYS[1], 'attempts', 1)
        local delay = math.min(tonumber(ARGV[3]) * 2 ^ math.min(attempts - 1, tonumber(ARGV[5])), tonumber(ARGV[4]))
        return redis.call('ZADD', KEYS[2], 'XX', tonumber(ARGV[2]) + delay * tonumber(ARGV[6]), ARGV[1])
        """;
#pragma warning restore MA0136

    readonly SemaphoreSlim _connect = new(1);
    readonly IDataProtector _protector = protection.CreateProtector("Cratis.AuthProxy.OnBehalfSessionEnd.v1");
    readonly string _prefix = "{" + config.Value.OnBehalf?.Redis?.KeyPrefix + "}:";
    ConnectionMultiplexer? _connection;

    RedisKey PendingKey => _prefix + "pending";

    RedisKey ExpiryKey => _prefix + "pending-expiry";

    TimeSpan Lease => lease ?? (((monitor?.CurrentValue ?? config.Value).OnBehalf?.Timeout ?? C.OnBehalf.DefaultTimeout) + OnBehalfEndRetryPolicy.LeaseMargin);

    /// <inheritdoc/>
    public async Task<bool> TryRecordEnd(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct) =>
        await RecordEnd(session, reason, endedAt, ct) is OnBehalfEndRecordStatus.Recorded or OnBehalfEndRecordStatus.RecordedWithoutRetry;

    /// <inheritdoc/>
    public async Task<OnBehalfEndRecordStatus> RecordEnd(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct)
    {
        try
        {
            var db = await Database(ct);
            return await Record(db, session, reason, endedAt, ct);
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            logger.SessionEndStoreCouldNotBeReachedDuringEnd();
            return OnBehalfEndRecordStatus.NotConfirmed;
        }
    }

    /// <inheritdoc/>
    public async Task<OnBehalfEndLookup> Find(string sessionId, CancellationToken ct)
    {
        try
        {
            var db = await Database(ct);
            var reason = await db.StringGetAsync(MarkerKey(Hash(sessionId))).WaitAsync(ct);
            if (reason.IsNull)
            {
                return default;
            }

            var marker = (int)reason;
            var parsed = (OnBehalfSessionEndReason)(marker < 0 ? -(marker + 1) : marker);
            return Enum.IsDefined(parsed) ? new(OnBehalfEndLookupStatus.Ended, parsed) : new(OnBehalfEndLookupStatus.Unavailable);
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            return new(OnBehalfEndLookupStatus.Unavailable);
        }
    }

    /// <inheritdoc/>
    public async Task<bool> IsAvailable(CancellationToken ct)
    {
        try
        {
            var db = await Database(ct);
            await db.PingAsync().WaitAsync(ct);
            return true;
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            return false;
        }
    }

    /// <inheritdoc/>
    public async Task Completed(string sessionId, bool acknowledged, CancellationToken ct)
    {
        try
        {
            var db = await Database(ct);
            var member = Hash(sessionId);
            if (acknowledged)
            {
                await RemovePending(db, member, acknowledged, ct);
                return;
            }

            RedisKey[] keys = [RecordKey(member), PendingKey];
            var jitterFactor = 1 - OnBehalfEndRetryPolicy.Jitter + (2 * OnBehalfEndRetryPolicy.Jitter * Random.Shared.NextDouble());
            RedisValue[] arguments =
            [
                member,
                clock.GetUtcNow().ToUnixTimeMilliseconds(),
                OnBehalfEndRetryPolicy.FirstDelayMilliseconds,
                OnBehalfEndRetryPolicy.MaximumDelayMilliseconds,
                OnBehalfEndRetryPolicy.MaximumExponent,
                jitterFactor,
            ];
            await db.ScriptEvaluateAsync(RescheduleScript, keys, arguments).WaitAsync(ct);
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            // The lease will expire and the idempotent notification can be resent.
        }
    }

    /// <inheritdoc/>
    public async Task Abandon(string sessionId, CancellationToken ct)
    {
        try
        {
            await RemovePending(await Database(ct), Hash(sessionId), false, ct);
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            // A later claim or retention expiry will remove the payload.
        }
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<OnBehalfPendingEnd>> ClaimDue(int max, CancellationToken ct)
    {
        if (max <= 0)
        {
            return [];
        }

        try
        {
            var db = await Database(ct);
            var now = clock.GetUtcNow();
            RedisValue[] arguments = [now.ToUnixTimeMilliseconds(), max, now.Add(Lease).ToUnixTimeMilliseconds()];
            var members = (RedisResult[]?)await db.ScriptEvaluateAsync(ClaimScript, [PendingKey, ExpiryKey], arguments).WaitAsync(ct);
            List<OnBehalfPendingEnd> claimed = [];
            foreach (var member in members ?? [])
            {
                var end = await ReadPending(db, (string?)member, ct);
                if (end is not null)
                {
                    claimed.Add(end);
                }
            }

            return claimed;
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            return [];
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _connection?.Dispose();
        _connect.Dispose();
    }

    static string Hash(string sessionId) => WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(sessionId)));

    static bool StoreFailed(Exception exception) =>
        exception is RedisException or TimeoutException or ArgumentException or InvalidOperationException or OperationCanceledException
            or InvalidCastException or FormatException or OverflowException or CryptographicException or JsonException;

    static OnBehalfPendingEnd? Parse(string plaintext, RedisValue attempts)
    {
        try
        {
            var record = JsonSerializer.Deserialize<EndRecord>(plaintext);
            return record?.Session is null ? null : new(record.Session, record.Reason, record.EndedAt, (int)attempts);
        }
        catch (Exception exception) when (exception is JsonException or FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    RedisKey MarkerKey(string member) => _prefix + "ended:" + member;

    RedisKey RecordKey(string member) => _prefix + "end:" + member;

    async Task<IDatabase> Database(CancellationToken ct)
    {
        await _connect.WaitAsync(ct);
        try
        {
            if (_connection is null)
            {
                var settings = ConfigurationOptions.Parse(config.Value.OnBehalf?.Redis?.ConnectionString ?? string.Empty);
                settings.AbortOnConnectFail = false;
                settings.ConnectTimeout = 2000;
                settings.AsyncTimeout = 2000;
                settings.SyncTimeout = 2000;
                settings.ConnectRetry = 0;
                settings.BacklogPolicy = BacklogPolicy.FailFast;
                _connection = await ConnectionMultiplexer.ConnectAsync(settings);
            }

            return _connection.IsConnected ? _connection.GetDatabase() : throw new InvalidOperationException("The ended-session store could not be reached.");
        }
        finally
        {
            _connect.Release();
        }
    }

    async Task<OnBehalfEndRecordStatus> Record(IDatabase db, OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var markerTtl = (OnBehalfEndRetryPolicy.MarkerUntil(session, endedAt) - now).TotalMilliseconds;
        var pendingTtl = (endedAt.Add(OnBehalfEndRetryPolicy.PendingRetention) - now).TotalMilliseconds;
        if (markerTtl < 1 || pendingTtl < 1)
        {
            return OnBehalfEndRecordStatus.NotConfirmed;
        }

        var sealedRecord = _protector.Protect(JsonSerializer.Serialize(new EndRecord(session, reason, endedAt)));
        var member = Hash(session.SessionId);
        RedisKey[] keys = [MarkerKey(member), RecordKey(member), PendingKey, ExpiryKey];
        RedisValue[] arguments = [(int)reason, (long)markerTtl, sealedRecord, (long)pendingTtl, now.Add(Lease).ToUnixTimeMilliseconds(), member, now.ToUnixTimeMilliseconds(), pendingLimit];
        var result = (int)await db.ScriptEvaluateAsync(RecordScript, keys, arguments).WaitAsync(ct);
        return (OnBehalfEndRecordStatus)result;
    }

    Task<RedisResult> RemovePending(IDatabase db, string member, bool acknowledged, CancellationToken ct) =>
        db.ScriptEvaluateAsync(RemoveScript, [RecordKey(member), PendingKey, MarkerKey(member), ExpiryKey], [member, acknowledged ? 1 : 0]).WaitAsync(ct);

    async Task<OnBehalfPendingEnd?> ReadPending(IDatabase db, string? member, CancellationToken ct)
    {
        if (member is null)
        {
            return null;
        }

        var fields = await db.HashGetAsync(RecordKey(member), ["record", "attempts"]).WaitAsync(ct);
        var sealedRecord = (string?)fields[0];
        if (sealedRecord is null)
        {
            await db.SortedSetRemoveAsync(PendingKey, member).WaitAsync(ct);
            return null;
        }

        string plaintext;
        try
        {
            plaintext = _protector.Unprotect(sealedRecord);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            // Data protection reports an unreachable or not yet refreshed key ring the same way as a bad payload, so keep
            // the record: the claim lease retries it later and its retention expiry removes it if it never opens.
            logger.SessionEndRecordCouldNotBeOpened(member);
            return null;
        }

        var end = Parse(plaintext, fields[1]);
        if (end is null)
        {
            // The payload opened but is malformed, so it can never be delivered. Discard only this record so the other
            // due ends are still delivered; the ended marker stays and keeps refusing the session.
            await RemovePending(db, member, false, ct);
            logger.SessionEndRecordDiscardedAsUnreadable(member);
        }

        return end;
    }

    sealed record EndRecord(OnBehalfSession Session, OnBehalfSessionEndReason Reason, DateTimeOffset EndedAt);
}
