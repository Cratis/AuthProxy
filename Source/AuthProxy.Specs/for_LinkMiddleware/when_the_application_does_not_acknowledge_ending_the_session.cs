// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions;

namespace Cratis.AuthProxy.for_LinkMiddleware;

public class when_the_application_does_not_acknowledge_ending_the_session : given.a_link_page_context
{
    void Establish()
    {
        var sessions = Substitute.For<IOnBehalfSessions>();
        sessions.End(_context, OnBehalfSessionEndReason.IdentityFlowStarted).Returns(OnBehalfEndStatus.EndedWithoutNotification);
        _context.RequestServices.GetService(typeof(IOnBehalfSessions)).Returns(sessions);
        _context.Request.Headers.Cookie = $"{Cookies.OnBehalf}=on-behalf-session";
        _context.Request.Path = $"{WellKnownPaths.Link}/github";
        PostForm(new Dictionary<string, string> { ["token"] = "link-capability" });
    }

    async Task Because() => await _middleware.InvokeAsync(_context);

    [Fact] void should_report_that_the_application_did_not_acknowledge_the_end() =>
        _context.Response.StatusCode.ShouldEqual(StatusCodes.Status502BadGateway);

    [Fact] void should_not_start_the_provider_challenge() =>
        _authenticationService.DidNotReceiveWithAnyArgs().ChallengeAsync(default!, default, default);
}
