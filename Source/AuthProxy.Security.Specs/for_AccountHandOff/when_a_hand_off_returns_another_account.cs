// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_AccountHandOff;

/// <summary>
/// A hand-off named the account it expects and the identity provider returned a different one. No session for that
/// account may exist — the reported failure is that it did, reached tenant resolution, and left the person on the
/// no-organization page with nothing explaining why.
/// </summary>
/// <param name="harness">The running proxy with a real OpenID Connect provider and the check configured.</param>
[Collection(AccountHandOffSpecCollection.Name)]
public class when_a_hand_off_returns_another_account(AccountHandOffHarness harness) : IAsyncLifetime
{
    AccountHandOffHarness.HandOffOutcome? _outcome;
    string _body = string.Empty;

    public async ValueTask InitializeAsync()
    {
        _outcome = await harness.HandOff(new AccountHandOffHarness.HandOffRequest
        {
            Envelope = harness.Envelope(),
            ReturnedSubject = AccountHandOffHarness.OtherSubject
        });
        _body = _outcome.Callback is null ? string.Empty : await _outcome.Callback.Content.ReadAsStringAsync();
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_refuse_the_callback() => Assert.Equal(HttpStatusCode.Forbidden, _outcome!.Callback!.StatusCode);

    [Fact]
    public void should_establish_no_session() => Assert.Null(harness.TicketOf(_outcome!.Callback!));

    [Fact]
    public void should_explain_which_account_was_expected() => Assert.Contains(AccountHandOffHarness.ExpectedAddress, _body, StringComparison.Ordinal);

    [Fact]
    public void should_offer_the_providers_own_chooser() =>
        Assert.Contains($"/.cratis/login/{AccountHandOffHarness.OidcProviderScheme}?returnUrl=%2F&amp;select_account=1", _body, StringComparison.Ordinal);

    [Fact]
    public void should_not_land_on_the_no_organization_page() => Assert.DoesNotContain("No organization", _body, StringComparison.Ordinal);

    [Fact]
    public void should_never_be_embeddable() => Assert.Equal("DENY", _outcome!.Callback!.Headers.GetValues("X-Frame-Options").Single());

    [Fact]
    public void should_re_arm_the_check_for_the_retry() =>
        Assert.Contains(
            AccountHandOffHarness.SetCookies(_outcome!.Callback!),
            header => AccountHandOffHarness.IsSettingOf(new() { Header = header, Name = Cookies.ExpectedAccount }));

    [Fact]
    public void should_keep_the_re_armed_account_out_of_reach_of_script() =>
        Assert.Contains(
            AccountHandOffHarness.SetCookies(_outcome!.Callback!),
            header => header.StartsWith($"{Cookies.ExpectedAccount}=", StringComparison.Ordinal)
                && header.Contains("httponly", StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void should_log_neither_subject_in_clear() =>
        Assert.False(harness.AllLogs.Mentioning(AccountHandOffHarness.ExpectedSubject)
            || harness.AllLogs.Mentioning(AccountHandOffHarness.OtherSubject));

    [Fact]
    public void should_log_no_address_in_clear() => Assert.False(harness.AllLogs.Mentioning(AccountHandOffHarness.ExpectedAddress));
}
