// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.given;
using Cratis.AuthProxy.OnBehalfSessions.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfSessions.when_starting;

/// <summary>
/// The session is pinned to the rehearsal the actor had selected when it started, like the tenant.
/// </summary>
public class and_the_actor_has_selected_a_rehearsal : a_session_coordinator
{
    OnBehalfStartResult _result;
    OnBehalfSession _restored;

    void Establish()
    {
        _configuration.Value.Rehearsals.Selection.Enabled = true;
        var rehearsalCookies = Rehearsals.given.rehearsal_cookies.For(_configuration.Monitor);
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(rehearsalCookies, _context, "Staging");
        _sessions = new(
            _configuration.Monitor,
            new OnBehalfSessionCookie(_protector),
            _grants,
            _notifier,
            new OnBehalfAttestations(_configuration.Monitor, _time),
            _ledger,
            _ends,
            Substitute.For<ILogger<OnBehalfSessions>>(),
            rehearsalCookies,
            Rehearsals.given.selection_lock.For(_configuration.Monitor, _time));
    }

    async Task Because()
    {
        _result = await _sessions.Start(_context, new(Sessions.Tenant, Sessions.Subject, Sessions.Issue));
        var cookie = SetCookie[(SetCookie.IndexOf($"{Cookies.OnBehalf}=", StringComparison.Ordinal) + Cookies.OnBehalf.Length + 1)..];
        _protector.TryUnprotect(Uri.UnescapeDataString(cookie[..cookie.IndexOf(';')]), out _restored).ShouldBeTrue();
    }

    [Fact] void should_start() => _result.Status.ShouldEqual(OnBehalfStartStatus.Started);
    [Fact] void should_pin_the_rehearsal() => _result.Session!.Rehearsal.ShouldEqual("Staging");
    [Fact] void should_carry_the_pinned_rehearsal_in_the_session_cookie() => _restored.Rehearsal.ShouldEqual("Staging");
}
