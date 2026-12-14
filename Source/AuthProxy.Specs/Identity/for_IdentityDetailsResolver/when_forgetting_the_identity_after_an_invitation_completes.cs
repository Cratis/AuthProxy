// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.given;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver;

/// <summary>
/// A signed-in person who opens an invitation link is resolved before the invitation is completed, and that answer
/// knows no invitation. Completing the invitation changes what the application answers for the same person, so
/// the answer remembered from before it must not stand in for the one after it: the Lobby would otherwise be told
/// there is no invitation to accept.
/// </summary>
public class when_forgetting_the_identity_after_an_invitation_completes : a_canonical_identity_details_resolver
{
    ClientPrincipal _principal;
    int _callsBeforeCompletion;
    HttpContext _completion;
    HttpContext _afterCompletion;

    async Task Establish()
    {
        _principal = Principal("workforce-a", "https://identity-a.example.com");
        await _resolver.Resolve(new DefaultHttpContext(), _principal, TenantId);
        _callsBeforeCompletion = _handler.Calls;
        _completion = new DefaultHttpContext();
        _completion.Request.Headers.Cookie = $"{Cookies.Identity}=remembered";
        _afterCompletion = new DefaultHttpContext();
    }

    async Task Because()
    {
        _resolver.Forget(_completion, _principal);
        await _resolver.Resolve(_afterCompletion, _principal, TenantId);
    }

    [Fact] void should_ask_the_application_again() => (_handler.Calls - _callsBeforeCompletion).ShouldEqual(1);
    [Fact] void should_retire_the_readable_identity() => _completion.Response.Headers.SetCookie.ToString().ShouldContain($"{Cookies.Identity}=;");
}
