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

/// <summary>Records shared ends in Redis and buffers ends recorded during an outage on this replica.</summary>
/// <param name="config">The AuthProxy configuration.</param>
/// <param name="clock">The time source.</param>
/// <param name="protection">Seals pending end records.</param>
/// <param name="fallback">Buffers ends on this replica while Redis cannot be reached.</param>
/// <param name="logger">The logger.</param>
/// <param name="lease">An explicit claim lease, overriding the one derived from configuration.</param>
/// <param name="monitor">The AuthProxy configuration monitor, used for the notification timeout.</param>
internal sealed class RedisOnBehalfSessionEnds(
    IOptions<C.AuthProxy> config,
    TimeProvider clock,
    IDataProtectionProvider protection,
    LocalOnBehalfSessionEnds fallback,
    ILogger<RedisOnBehalfSessionEnds> logger,
    TimeSpan? lease = null,
    IOptionsMonitor<C.AuthProxy>? monitor = null) : IOnBehalfSessionEnds, IDisposable
{
    // Line endings inside the Lua scripts do not matter to Redis.
#pragma warning disable MA0136 // Raw String contains an implicit end of line character

    /// <summary>Records the ended marker and, when given, the pending record; the two are independent, so flushing an acknowledged fallback end writes only the marker.</summary>
    const string RecordScript = """
        if redis.call('EXISTS', KEYS[1], KEYS[2]) ~= 0 then return 0 end
        if not redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2], 'NX') then return 0 end
        if ARGV[3] ~= '' then
            redis.call('HSET', KEYS[2], 'record', ARGV[3], 'attempts', ARGV[4])
            redis.call('PEXPIRE', KEYS[2], ARGV[5])
            redis.call('ZADD', KEYS[3], ARGV[6], ARGV[7])
        end
        return 1
        """;

    const string ClaimScript = """
        local claimed = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, ARGV[2])
        for _, member in ipairs(claimed) do redis.call('ZADD', KEYS[1], ARGV[3], member) end
        return claimed
        """;

    const string RemoveScript = """
        redis.call('ZREM', KEYS[2], ARGV[1])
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
    readonly SemaphoreSlim _bufferAccess = new(1);
    readonly IDataProtector _protector = protection.CreateProtector("Cratis.AuthProxy.OnBehalfSessionEnd.v1");
    readonly string _prefix = "{" + config.Value.OnBehalf?.Redis?.KeyPrefix + "}:";
    ConnectionMultiplexer? _connection;

    RedisKey PendingKey => _prefix + "pending";

    TimeSpan Lease => lease ?? (((monitor?.CurrentValue ?? config.Value).OnBehalf?.Timeout ?? C.OnBehalf.DefaultTimeout) + OnBehalfEndRetryPolicy.LeaseMargin);

    /// <inheritdoc/>
    public async Task<bool> TryRecordEnd(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct)
    {
        await _bufferAccess.WaitAsync(ct);
        try
        {
            if ((await fallback.Find(session.SessionId, ct)).Status == OnBehalfEndLookupStatus.Ended)
            {
                return false;
            }

            return await RecordOrBuffer(session, reason, endedAt, ct);
        }
        finally
        {
            _bufferAccess.Release();
        }
    }

    /// <inheritdoc/>
    public async Task<OnBehalfEndLookup> Find(string sessionId, CancellationToken ct)
    {
        var buffered = await fallback.Find(sessionId, ct);
        if (buffered.Status == OnBehalfEndLookupStatus.Ended)
        {
            return buffered;
        }

        try
        {
            var db = await Database(ct);
            var reason = await db.StringGetAsync(MarkerKey(Hash(sessionId))).WaitAsync(ct);
            if (reason.IsNull)
            {
                return default;
            }

            var parsed = (OnBehalfSessionEndReason)(int)reason;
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
        if (await CompleteBuffered(sessionId, acknowledged, ct))
        {
            return;
        }

        try
        {
            var db = await Database(ct);
            var member = Hash(sessionId);
            RedisKey[] keys = [RecordKey(member), PendingKey];
            if (acknowledged)
            {
                await db.ScriptEvaluateAsync(RemoveScript, keys, [member]).WaitAsync(ct);
                return;
            }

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
    public Task Abandon(string sessionId, CancellationToken ct) => Completed(sessionId, true, ct);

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
            await Flush(db, ct);
            var now = clock.GetUtcNow();
            RedisValue[] arguments = [now.ToUnixTimeMilliseconds(), max, now.Add(Lease).ToUnixTimeMilliseconds()];
            var members = (RedisResult[]?)await db.ScriptEvaluateAsync(ClaimScript, [PendingKey], arguments).WaitAsync(ct);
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
            return await fallback.ClaimDue(max, ct);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _connection?.Dispose();
        _connect.Dispose();
        _bufferAccess.Dispose();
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

    async Task<bool> RecordOrBuffer(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct)
    {
        try
        {
            var marker = new LocalOnBehalfSessionEnds.Marker(reason, OnBehalfEndRetryPolicy.MarkerUntil(session, endedAt));
            var pending = new LocalOnBehalfSessionEnds.Scheduled(new(session, reason, endedAt, 0), clock.GetUtcNow().Add(Lease));
            var db = await Database(ct);
            return await Record(db, new(session.SessionId, marker, pending), ct);
        }
        catch (Exception exception) when (StoreFailed(exception))
        {
            logger.SessionEndStoreCouldNotBeReachedDuringEnd();
            var recorded = await fallback.TryRecordEnd(session, reason, endedAt, ct);
            if (recorded)
            {
                logger.SessionEndRecordedOnThisReplica(session.SessionId);
            }

            return recorded;
        }
    }

    async Task<bool> Record(IDatabase db, LocalOnBehalfSessionEnds.BufferedEnd buffered, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var markerTtl = buffered.Marker.Until.ToUnixTimeMilliseconds() - now.ToUnixTimeMilliseconds();
        if (markerTtl <= 0)
        {
            return false;
        }

        var pending = buffered.Pending;
        var record = pending?.End;
        var pendingTtl = (record?.EndedAt.Add(OnBehalfEndRetryPolicy.PendingRetention).ToUnixTimeMilliseconds() - now.ToUnixTimeMilliseconds()) ?? 0;
        var sealedRecord = record is not null && pendingTtl > 0
            ? _protector.Protect(JsonSerializer.Serialize(new EndRecord(record.Session, record.Reason, record.EndedAt)))
            : string.Empty;
        var member = Hash(buffered.SessionId);
        RedisKey[] keys = [MarkerKey(member), RecordKey(member), PendingKey];
        RedisValue[] arguments =
        [
            (int)buffered.Marker.Reason,
            markerTtl,
            sealedRecord,
            record?.Attempts ?? 0,
            pendingTtl,
            pending?.Due.ToUnixTimeMilliseconds() ?? 0,
            member,
        ];
        var result = await db.ScriptEvaluateAsync(RecordScript, keys, arguments).WaitAsync(ct);
        return (int)result == 1;
    }

    async Task Flush(IDatabase db, CancellationToken ct)
    {
        await _bufferAccess.WaitAsync(ct);
        try
        {
            foreach (var buffered in fallback.Snapshot())
            {
                await Record(db, buffered, ct);
                fallback.RemoveBuffered(buffered.SessionId);
            }
        }
        finally
        {
            _bufferAccess.Release();
        }
    }

    async Task<bool> CompleteBuffered(string sessionId, bool acknowledged, CancellationToken ct)
    {
        await _bufferAccess.WaitAsync(ct);
        try
        {
            if ((await fallback.Find(sessionId, ct)).Status != OnBehalfEndLookupStatus.Ended)
            {
                return false;
            }

            await fallback.Completed(sessionId, acknowledged, ct);
            return true;
        }
        finally
        {
            _bufferAccess.Release();
        }
    }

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
            await db.ScriptEvaluateAsync(RemoveScript, [RecordKey(member), PendingKey], [member]).WaitAsync(ct);
            logger.SessionEndRecordDiscardedAsUnreadable(member);
        }

        return end;
    }

    sealed record EndRecord(OnBehalfSession Session, OnBehalfSessionEndReason Reason, DateTimeOffset EndedAt);
}
