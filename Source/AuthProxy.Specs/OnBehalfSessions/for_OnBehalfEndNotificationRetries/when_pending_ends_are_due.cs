// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfEndNotificationRetries;

public class when_pending_ends_are_due : Specification
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task should_send_the_original_end_and_record_the_outcome(bool acknowledged)
    {
        using var scenario = new RetryScenario();
        scenario.Notifier.Ended(scenario.End.Session, scenario.End.Reason, scenario.End.EndedAt, CancellationToken.None).Returns(acknowledged);
        await scenario.Retries.RetryDue(CancellationToken.None);
        await scenario.Notifier.Received(1).Ended(scenario.End.Session, scenario.End.Reason, scenario.End.EndedAt, CancellationToken.None);
        await scenario.Store.Received(1).Completed(scenario.End.Session.SessionId, acknowledged, CancellationToken.None);
    }

    [Fact]
    public async Task should_abandon_an_end_after_24_hours_without_sending_again()
    {
        using var scenario = new RetryScenario();
        scenario.Time.Advance(TimeSpan.FromHours(24));
        await scenario.Retries.RetryDue(CancellationToken.None);
        await scenario.Store.Received(1).Abandon(scenario.End.Session.SessionId, CancellationToken.None);
        scenario.Notifier.ReceivedCalls().ShouldBeEmpty();
        scenario.Log.Levels.ShouldContain(LogLevel.Error);
        scenario.Log.Text.ShouldContain(scenario.End.Session.SessionId);
    }

    [Fact]
    public async Task should_send_nothing_when_on_behalf_is_disabled()
    {
        using var scenario = new RetryScenario();
        scenario.Configuration.Value.OnBehalf = null;
        await scenario.Retries.RetryDue(CancellationToken.None);
        scenario.Notifier.ReceivedCalls().ShouldBeEmpty();
    }

    sealed class RetryScenario : IDisposable
    {
        public RetryScenario()
        {
            Store.ClaimDue(Arg.Any<int>(), CancellationToken.None).Returns(new[] { End });
            Retries = new(Configuration.Monitor, Store, Notifier, Time, Log);
        }

        public OnBehalfConfiguration Configuration { get; } = new();
        public ManualTime Time { get; } = new(DateTimeOffset.UnixEpoch);
        public OnBehalfPendingEnd End { get; } = new(Sessions.At(DateTimeOffset.UnixEpoch), OnBehalfSessionEndReason.GrantExpired, DateTimeOffset.UnixEpoch, 1);
        public IOnBehalfSessionEnds Store { get; } = Substitute.For<IOnBehalfSessionEnds>();
        public IOnBehalfSessionNotifier Notifier { get; } = Substitute.For<IOnBehalfSessionNotifier>();
        public RecordingLogger<OnBehalfEndNotificationRetries> Log { get; } = new();
        public OnBehalfEndNotificationRetries Retries { get; }

        public void Dispose() => Retries.Dispose();
    }
}
