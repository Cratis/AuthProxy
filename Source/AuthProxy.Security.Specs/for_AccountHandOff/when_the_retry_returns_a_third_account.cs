// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_AccountHandOff;

/// <summary>
/// The reported incident shows a second attempt coming back as yet another account, so <em>Use another account</em>
/// carries the same check: the retry presents no envelope of its own and is still refused.
/// </summary>
/// <param name="harness">The running proxy with a real OpenID Connect provider and the check configured.</param>
[Collection(AccountHandOffSpecCollection.Name)]
public class when_the_retry_returns_a_third_account(AccountHandOffHarness harness) : IAsyncLifetime
{
    AccountHandOffHarness.HandOffOutcome? _retry;
    string _body = string.Empty;

    public async ValueTask InitializeAsync()
    {
        var refused = await harness.HandOff(new AccountHandOffHarness.HandOffRequest
        {
            Envelope = harness.Envelope(),
            ReturnedSubject = AccountHandOffHarness.OtherSubject
        });

        _retry = await harness.HandOff(new AccountHandOffHarness.HandOffRequest
        {
            ReturnedSubject = "account-c-subject",
            Cookies = AccountHandOffHarness.SessionFrom(refused.Callback!)
        });
        _body = _retry.Callback is null ? string.Empty : await _retry.Callback.Content.ReadAsStringAsync();
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_refuse_the_retry_too() => Assert.Equal(HttpStatusCode.Forbidden, _retry!.Callback!.StatusCode);

    [Fact]
    public void should_establish_no_session_for_the_third_account() => Assert.Null(harness.TicketOf(_retry!.Callback!));

    [Fact]
    public void should_still_name_the_account_the_hand_off_expected() =>
        Assert.Contains(AccountHandOffHarness.ExpectedAddress, _body, StringComparison.Ordinal);

    [Fact]
    public void should_still_keep_the_handshake_on_this_host() => Assert.True(_retry!.Authorization is not null);
}
