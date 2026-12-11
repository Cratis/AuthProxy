// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.AccessTokens.given;

namespace Cratis.AuthProxy.AccessTokens.for_UserAccessTokens;

public class when_the_browser_cancels_after_a_queued_refresh_rotates : given.user_access_tokens
{
    static readonly TimeSpan _providerLatency = TimeSpan.FromSeconds(6);
    static readonly TimeSpan _specDeadline = TimeSpan.FromSeconds(15);

    Exception? _browserError;
    UserAccessTokenResult _waiter;
    UserTokenSession? _session;

    async Task Because()
    {
        var reportingStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var billingRotated = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var deliverRotation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _endpoint.AnswerAsync = async cancellationToken =>
        {
            // Each response fits the redemption budget, but their combined latency does not.
            switch (_endpoint.Received.Count)
            {
                case 1:
                    reportingStarted.SetResult();
                    await Task.Delay(_providerLatency, TimeProvider.System, cancellationToken);
                    return TokenEndpoint.Bearer("reporting-token", 3600);
                case 2:
                    billingRotated.SetResult();
                    await deliverRotation.Task.WaitAsync(_specDeadline, TimeProvider.System, cancellationToken);
                    await Task.Delay(_providerLatency, TimeProvider.System, cancellationToken);
                    return TokenEndpoint.Bearer("billing-token", 3600, "rotated-refresh-token");
                default:
                    return TokenEndpoint.Error("invalid_grant");
            }
        };

        var reporting = Get();
        await reportingStarted.Task.WaitAsync(_specDeadline, TimeProvider.System);
        _accessToken = new() { Resource = "https://billing.example.com" };
        using var browser = new CancellationTokenSource();
        var billing = _tokens.GetFor(_sessionId, _accessToken, browser.Token);
        await billingRotated.Task.WaitAsync(_specDeadline, TimeProvider.System);
        await browser.CancelAsync();
        _browserError = await Catch.Exception(() => billing.WaitAsync(_specDeadline, TimeProvider.System));
        var waiter = Get();
        deliverRotation.SetResult();

        await reporting.WaitAsync(_specDeadline, TimeProvider.System);
        _waiter = await waiter.WaitAsync(_specDeadline, TimeProvider.System);
        _session = await _store.Get(_sessionId, CancellationToken.None);
    }

    [Fact] void should_let_the_browser_stop_waiting() => (_browserError is OperationCanceledException).ShouldBeTrue();
    [Fact] void should_let_the_queued_redemption_use_its_own_budget() => _waiter.Token.ShouldEqual("billing-token");
    [Fact] void should_not_redeem_again_for_the_waiter() => _endpoint.Received.Count.ShouldEqual(2);
    [Fact] void should_persist_the_rotation_after_browser_cancellation() => _session!.RefreshToken.ShouldEqual("rotated-refresh-token");
}
