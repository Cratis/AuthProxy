// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_AccountHandOff;

/// <summary>
/// The account the hand-off named is the account the identity provider returned, so the sign-in completes exactly as
/// it always did and the constraint is consumed rather than carried into the session.
/// </summary>
/// <param name="harness">The running proxy with a real OpenID Connect provider and the check configured.</param>
[Collection(AccountHandOffSpecCollection.Name)]
public class when_a_hand_off_returns_the_expected_account(AccountHandOffHarness harness) : IAsyncLifetime
{
    AccountHandOffHarness.HandOffOutcome? _outcome;
    Microsoft.AspNetCore.Authentication.AuthenticationProperties? _ticket;

    public async ValueTask InitializeAsync()
    {
        _outcome = await harness.HandOff(new AccountHandOffHarness.HandOffRequest { Envelope = harness.Envelope() });
        _ticket = harness.TicketOf(_outcome.Callback!);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_steer_the_provider_to_the_named_account() =>
        Assert.Equal(AccountHandOffHarness.ExpectedAddress, _outcome!.Authorization!["login_hint"].ToString());

    [Fact]
    public void should_establish_a_session() => Assert.NotNull(_ticket);

    [Fact]
    public void should_carry_no_expected_account_into_the_session() =>
        Assert.False(_ticket!.Items.ContainsKey(Authentication.ExpectedAccountBinding.SubjectStateKey));

    [Fact]
    public void should_carry_no_address_into_the_session() => Assert.DoesNotContain(AccountHandOffHarness.ExpectedAddress, _ticket!.Items.Values);

    [Fact]
    public void should_disarm_the_retry() =>
        Assert.Contains(
            AccountHandOffHarness.SetCookies(_outcome!.Callback!),
            header => AccountHandOffHarness.IsDeletionOf(new() { Header = header, Name = Cookies.ExpectedAccount }));
}
