// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfMiddleware.when_the_session_end_cannot_be_confirmed;

public class and_entering_an_invitation : a_refused_identity_flow
{
    protected override string IdentityFlowPath => $"{WellKnownPaths.InvitePathPrefix}/some-token";

    [Fact] void should_be_unavailable() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status503ServiceUnavailable);

    [Fact] void should_not_continue_the_identity_flow() => _nextCalled.ShouldBeFalse();

    [Fact] void should_keep_the_on_behalf_cookie() =>
        _context.Response.Headers.SetCookie.Any(cookie => cookie?.StartsWith($"{Cookies.OnBehalf}=", StringComparison.Ordinal) == true).ShouldBeFalse();

    [Fact] void should_not_report_an_ended_session() => _context.Response.Headers.ContainsKey(Headers.OnBehalfEnded).ShouldBeFalse();
}
