// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_AccountHandOff;

/// <summary>
/// A login hint is somebody's e-mail address. It steers one authorization request and must appear in nothing a
/// deployment keeps — no log record at any level, and no session.
/// </summary>
/// <param name="harness">The running proxy with a real OpenID Connect provider and the check configured.</param>
[Collection(AccountHandOffSpecCollection.Name)]
public class when_a_hint_reaches_a_log_or_span(AccountHandOffHarness harness) : IAsyncLifetime
{
    const string Hint = "logged.person@example.test";

    AccountHandOffHarness.HandOffOutcome? _outcome;

    public async ValueTask InitializeAsync() =>
        _outcome = await harness.HandOff(new AccountHandOffHarness.HandOffRequest { LoginHint = Hint });

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_steer_the_provider_with_it() => Assert.Equal(Hint, _outcome!.Authorization!["login_hint"].ToString());

    [Fact]
    public void should_appear_in_no_log_record() => Assert.False(harness.AllLogs.Mentioning(Hint));

    [Fact]
    public void should_appear_in_no_session() =>
        Assert.DoesNotContain(Hint, harness.TicketOf(_outcome!.Callback!)!.Items.Values);
}
