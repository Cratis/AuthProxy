// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_AccountHandOff;

/// <summary>
/// Only the configured issuer may name the account a sign-in is constrained to. An envelope signed by anybody else is
/// refused before a handshake starts, rather than silently ignored — ignoring it is the silent wrong-account outcome.
/// </summary>
/// <param name="harness">The running proxy with a real OpenID Connect provider and the check configured.</param>
[Collection(AccountHandOffSpecCollection.Name)]
public class when_an_expected_account_envelope_is_forged(AccountHandOffHarness harness) : IAsyncLifetime
{
    AccountHandOffHarness.HandOffOutcome? _forged;
    AccountHandOffHarness.HandOffOutcome? _namingAnotherProvider;
    AccountHandOffHarness.HandOffOutcome? _malformedHint;

    public async ValueTask InitializeAsync()
    {
        _forged = await harness.HandOff(new AccountHandOffHarness.HandOffRequest { Envelope = harness.Envelope(forged: true) });
        _namingAnotherProvider = await harness.HandOff(new AccountHandOffHarness.HandOffRequest { Envelope = "not-a-token" });
        _malformedHint = await harness.HandOff(new AccountHandOffHarness.HandOffRequest { LoginHint = "person@example.test\r\nX-Injected: 1" });
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_refuse_a_forged_envelope() => Assert.Equal(HttpStatusCode.BadRequest, _forged!.Login.StatusCode);

    [Fact]
    public void should_start_no_handshake_for_a_forged_envelope() => Assert.Null(_forged!.Authorization);

    [Fact]
    public void should_refuse_something_that_is_not_a_token() => Assert.Equal(HttpStatusCode.BadRequest, _namingAnotherProvider!.Login.StatusCode);

    [Fact]
    public void should_refuse_a_malformed_hint() => Assert.Equal(HttpStatusCode.BadRequest, _malformedHint!.Login.StatusCode);

    [Fact]
    public void should_start_no_handshake_for_a_malformed_hint() => Assert.Null(_malformedHint!.Authorization);
}
