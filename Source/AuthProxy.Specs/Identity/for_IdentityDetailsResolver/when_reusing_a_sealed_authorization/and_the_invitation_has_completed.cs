// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_reusing_a_sealed_authorization;

/// <summary>
/// The sealed record issued before the invitation completed says the person is authorized, and carries no
/// invitation. Once the invitation completes it must stop skipping the question, or the Lobby never learns which
/// invitation the person has accepted.
/// </summary>
public class and_the_invitation_has_completed : given.a_resolver_with_issued_identity_cookies
{
    async Task Establish()
    {
        await IssueIdentityCookies();
        _context.Request.Headers.Cookie = $"{_bobSealedCookie}; {_bobReadableCookie}";
    }

    void Because() => _resolver.Forget(_context, _bob);

    [Fact] void should_expire_the_sealed_record() => _context.Response.Headers.SetCookie.ToString().ShouldContain($"{Cookies.IdentityAuthorization}=;");
    [Fact] void should_expire_the_readable_cookie() => _context.Response.Headers.SetCookie.ToString().ShouldContain($"{Cookies.Identity}=;");
}
