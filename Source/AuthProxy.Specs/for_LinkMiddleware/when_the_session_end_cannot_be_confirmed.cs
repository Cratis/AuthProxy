// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_the_session_end_cannot_be_confirmed : given.a_link_page_context
{
    void Establish()
    {
        _context.Request.Path = $"{WellKnownPaths.Link}/github";
        _context.Request.Headers.Cookie = $"{Cookies.OnBehalf}=protected";
        PostForm(new Dictionary<string, string> { ["token"] = "the-link-token" });

        var sessions = Substitute.For<IOnBehalfSessions>();
        sessions.End(_context, OnBehalfSessionEndReason.IdentityFlowStarted).Returns(OnBehalfEndStatus.EndNotConfirmed);
        _context.RequestServices.GetService(typeof(IOnBehalfSessions)).Returns(sessions);
    }

    async Task Because() => await _middleware.InvokeAsync(_context);

    [Fact] void should_refuse_the_link() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status502BadGateway);

    [Fact] async Task should_not_challenge_the_provider() =>
        await _authenticationService.DidNotReceiveWithAnyArgs().ChallengeAsync(default!, default, default);

    [Fact] void should_keep_the_on_behalf_cookie() =>
        _context.Response.Headers.SetCookie.Any(cookie => cookie?.StartsWith($"{Cookies.OnBehalf}=", StringComparison.Ordinal) == true).ShouldBeFalse();

    [Fact] void should_not_report_an_ended_session() => _context.Response.Headers.ContainsKey(Headers.OnBehalfEnded).ShouldBeFalse();
}
