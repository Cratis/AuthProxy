// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfMiddleware.given;

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfMiddleware.when_the_session_end_cannot_be_confirmed;

public abstract class a_refused_identity_flow : an_on_behalf_middleware
{
    protected abstract string IdentityFlowPath { get; }

    void Establish()
    {
        _context.Request.Path = IdentityFlowPath;
        _context.Request.Headers.Cookie = $"{Cookies.OnBehalf}=protected";
        _sessions.End(_context, OnBehalfSessionEndReason.IdentityFlowStarted).Returns(OnBehalfEndStatus.EndNotConfirmed);
    }

    async Task Because() => await _middleware.InvokeAsync(_context);
}
