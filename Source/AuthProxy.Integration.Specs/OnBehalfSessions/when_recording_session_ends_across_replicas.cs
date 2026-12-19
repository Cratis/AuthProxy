// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using StackExchange.Redis;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Integration.Specs.OnBehalfSessions;

/// <summary>Exercises shared end records, retry leases and outage recovery against Redis.</summary>
/// <param name="redis">The shared Redis process.</param>
[Collection(RedisReplayCollection.Name)]
public class when_recording_session_ends_across_replicas(RedisReplayFixture redis) : Specification
{
    static readonly TimeSpan _lease = TimeSpan.FromSeconds(6);
    readonly EphemeralDataProtectionProvider _protection = new();
    readonly ManualTime _clock = new(DateTimeOffset.UtcNow);

    // The specification instance is shared by every scenario in this class, so each scenario starts with its own key prefix.
    string _prefix = NewPrefix();

    /// <summary>Only the first replica records the end, and both replicas see why it ended.</summary>
    /// <returns>The scenario operation.</returns>
    [Fact]
    public async Task should_revoke_the_session_on_both_replicas_and_preserve_the_original_end()
    {
        _prefix = NewPrefix();
        using var first = Replica();
        using var second = Replica();
        var at = _clock.GetUtcNow();
        var session = Session(at);
        var results = await Task.WhenAll(
            first.TryRecordEnd(session, OnBehalfSessionEndReason.GrantExpired, at, CancellationToken.None),
            second.TryRecordEnd(session, OnBehalfSessionEndReason.EndedByActor, at, CancellationToken.None));
        results.Count(recorded => recorded).ShouldEqual(1);
        var expected = results[0] ? OnBehalfSessionEndReason.GrantExpired : OnBehalfSessionEndReason.EndedByActor;
        (await first.Find(session.SessionId, CancellationToken.None)).Reason.ShouldEqual(expected);
        (await second.Find(session.SessionId, CancellationToken.None)).Reason.ShouldEqual(expected);

        _clock.Advance(TimeSpan.FromHours(24));
        (await second.TryRecordEnd(session, OnBehalfSessionEndReason.ActorChanged, _clock.GetUtcNow(), CancellationToken.None)).ShouldBeFalse();
        var pending = (await second.ClaimDue(1, CancellationToken.None)).Single();
        pending.Reason.ShouldEqual(expected);
        pending.EndedAt.ShouldEqual(at);
        OnBehalfEndRetryPolicy.IsExhausted(pending.EndedAt, _clock.GetUtcNow()).ShouldBeTrue();
    }

    /// <summary>Another replica can claim an abandoned lease, while Redis never exposes the session data in plaintext.</summary>
    /// <returns>The scenario operation.</returns>
    [Fact]
    public async Task should_lease_the_sealed_notification_to_another_replica_after_the_claim_expires()
    {
        _prefix = NewPrefix();
        using var first = Replica();
        using var second = Replica();
        var at = _clock.GetUtcNow();
        var session = Session(at);
        await first.TryRecordEnd(session, OnBehalfSessionEndReason.GrantExpired, at, CancellationToken.None);
        _clock.Advance(_lease);
        (await first.ClaimDue(1, CancellationToken.None)).Single().Session.ShouldEqual(session);
        (await second.ClaimDue(1, CancellationToken.None)).ShouldBeEmpty();
        _clock.Advance(_lease);
        (await second.ClaimDue(1, CancellationToken.None)).Single().Session.ShouldEqual(session);

        var prefix = "{" + _prefix + "}:";
        var members = await redis.Database.SortedSetRangeByRankAsync(prefix + "pending");
        var member = members.Single().ToString();
        member.Contains(session.SessionId, StringComparison.Ordinal).ShouldBeFalse();
        var stored = (await redis.Database.HashGetAsync(prefix + "end:" + member, "record")).ToString();
        string.IsNullOrEmpty(stored).ShouldBeFalse();
        stored.Contains(session.SessionId, StringComparison.Ordinal).ShouldBeFalse();
        stored.Contains(session.Subject, StringComparison.Ordinal).ShouldBeFalse();
        new OnBehalfSessionProtector(_protection).TryUnprotect(stored, out _).ShouldBeFalse();
    }

    /// <summary>During an outage the other replica fails closed, and recovery shares the buffered end.</summary>
    /// <returns>The scenario operation.</returns>
    [Fact]
    public async Task should_buffer_the_end_during_an_outage_and_share_it_on_recovery()
    {
        _prefix = NewPrefix();
        var buffer = new LocalOnBehalfSessionEnds(_clock, lease: _lease);
        using var first = Replica(buffer);
        using var second = Replica();
        var at = _clock.GetUtcNow();
        var session = Session(at);
        var acknowledged = session with { SessionId = "acknowledged-session" };
        var stop = CancellationToken.None;
        await redis.Stop();
        try
        {
            (await first.TryRecordEnd(session, OnBehalfSessionEndReason.EndedByActor, at, stop)).ShouldBeTrue();
            await first.Completed(session.SessionId, false, stop);
            (await first.Find(session.SessionId, stop)).Status.ShouldEqual(OnBehalfEndLookupStatus.Ended);
            (await second.Find(session.SessionId, stop)).Status.ShouldEqual(OnBehalfEndLookupStatus.Unavailable);
            await first.TryRecordEnd(acknowledged, OnBehalfSessionEndReason.GrantExpired, at, stop);
            await first.Completed(acknowledged.SessionId, true, stop);
        }
        finally
        {
            await redis.Start();
        }

        _clock.Advance(TimeSpan.FromSeconds(7));

        // Testcontainers can remap the host port. Keep the first replica's buffer, but reconnect both
        // stores to the fixture's new endpoint.
        using var recovered = Replica(buffer);
        using var observer = Replica();
        var pending = (await recovered.ClaimDue(2, stop)).Single();
        pending.Session.ShouldEqual(session);
        pending.Attempts.ShouldEqual(1);
        (await observer.Find(session.SessionId, stop)).Reason.ShouldEqual(OnBehalfSessionEndReason.EndedByActor);
        (await observer.Find(acknowledged.SessionId, stop)).Reason.ShouldEqual(OnBehalfSessionEndReason.GrantExpired);
    }

    /// <summary>A malformed pending record is discarded without blocking the other due ends, and its session stays ended.</summary>
    /// <returns>The scenario operation.</returns>
    [Fact]
    public async Task should_discard_a_malformed_record_and_still_deliver_the_other_ends()
    {
        _prefix = NewPrefix();
        using var replica = Replica();
        var at = _clock.GetUtcNow();
        var corrupt = Session(at) with { SessionId = "corrupt-session" };
        var readable = Session(at) with { SessionId = "readable-session" };
        await replica.TryRecordEnd(corrupt, OnBehalfSessionEndReason.GrantExpired, at, CancellationToken.None);
        await replica.TryRecordEnd(readable, OnBehalfSessionEndReason.EndedByActor, at, CancellationToken.None);
        var prefix = "{" + _prefix + "}:";
        var member = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(corrupt.SessionId)));
        var malformed = _protection.CreateProtector("Cratis.AuthProxy.OnBehalfSessionEnd.v1").Protect("not a session end");
        await redis.Database.HashSetAsync(prefix + "end:" + member, "record", malformed);
        _clock.Advance(_lease);

        (await replica.ClaimDue(2, CancellationToken.None)).Single().Session.ShouldEqual(readable);
        (await redis.Database.KeyExistsAsync(prefix + "end:" + member)).ShouldBeFalse();
        (await redis.Database.SortedSetScoreAsync(prefix + "pending", member)).ShouldBeNull();
        (await replica.Find(corrupt.SessionId, CancellationToken.None)).Reason.ShouldEqual(OnBehalfSessionEndReason.GrantExpired);
    }

    /// <summary>A record that cannot be opened because the key ring failed to refresh is kept, even though sealing still works, and is delivered once the key ring recovers.</summary>
    /// <returns>The scenario operation.</returns>
    [Fact]
    public async Task should_keep_the_record_while_the_key_ring_is_unavailable()
    {
        _prefix = NewPrefix();
        var keyRing = new SwitchableProtection(_protection);
        using var replica = Replica(protection: keyRing);
        var at = _clock.GetUtcNow();
        var session = Session(at);
        await replica.TryRecordEnd(session, OnBehalfSessionEndReason.GrantExpired, at, CancellationToken.None);
        _clock.Advance(_lease);

        keyRing.Unavailable = true;
        (await replica.ClaimDue(1, CancellationToken.None)).ShouldBeEmpty();
        (await redis.Database.SortedSetLengthAsync("{" + _prefix + "}:pending")).ShouldEqual(1L);
        keyRing.Unavailable = false;
        _clock.Advance(_lease);

        (await replica.ClaimDue(1, CancellationToken.None)).Single().Session.ShouldEqual(session);
    }

    static string NewPrefix() => "on-behalf-spec-" + Guid.NewGuid().ToString("N");

    static OnBehalfSession Session(DateTimeOffset at) => new(
        "original-session-id", new("provider", "actor", "actor@example.test"), "tenant", "represented-subject", "issue", at, at.AddHours(1));

    RedisOnBehalfSessionEnds Replica(LocalOnBehalfSessionEnds? buffer = null, IDataProtectionProvider? protection = null)
    {
        var options = Options.Create(new C.AuthProxy
        {
            OnBehalf = new()
            {
                SessionStore = C.OnBehalfSessionStore.Redis,
                Redis = new() { ConnectionString = redis.Endpoint, KeyPrefix = _prefix },
            },
        });
        return new(options, _clock, protection ?? _protection, buffer ?? new(_clock, lease: _lease), NullLogger<RedisOnBehalfSessionEnds>.Instance, _lease);
    }

    sealed class SwitchableProtection(IDataProtectionProvider inner) : IDataProtectionProvider, IDataProtector
    {
        IDataProtector? _protector;

        public bool Unavailable { get; set; }

        public IDataProtector CreateProtector(string purpose)
        {
            _protector = inner.CreateProtector(purpose);
            return this;
        }

        /// <summary>Seals with the cached default key, which keeps working while a key ring refresh fails.</summary>
        /// <param name="plaintext">The data to seal.</param>
        /// <returns>The sealed data.</returns>
        public byte[] Protect(byte[] plaintext) => _protector!.Protect(plaintext);

        public byte[] Unprotect(byte[] protectedData) => Unavailable
            ? throw new CryptographicException("key ring refresh failed", new RedisConnectionException(ConnectionFailureType.UnableToConnect, "key ring store unavailable"))
            : _protector!.Unprotect(protectedData);
    }

    sealed class ManualTime(DateTimeOffset start) : TimeProvider
    {
        DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan elapsed) => _now = _now.Add(elapsed);
    }
}
