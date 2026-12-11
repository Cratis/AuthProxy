// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.ForwardedIdentity.for_IdentityEndpointCaller;

[PerFactSpecificationLifecycle]
public class when_the_service_repeats_a_verdict_property : given.a_caller_answered_by_the_service
{
    string _body = string.Empty;

    protected override Task<HttpResponseMessage> Respond(CancellationToken cancellationToken) =>
        Task.FromResult(Json(HttpStatusCode.OK, _body));

    [Theory]
    [InlineData("""{"isAuthorized":true,"IsAuthorized":false}""")]
    [InlineData("""{"IsAuthorized":false,"isAuthorized":true}""")]
    [InlineData("""{"isAuthorized":true,"isAuthorized":true}""")]
    [InlineData("""{"isAuthorized":true,"isAuthenticated":true,"IsAuthenticated":true}""")]
    [InlineData("""{"isAuthorized":true,"IsAuthorized":null}""")]
    public async Task should_treat_the_response_as_unreadable(string body)
    {
        _body = body;

        var outcome = await Call(CancellationToken.None);

        (outcome.Status, outcome.Reason).ShouldEqual((IdentityVerificationStatus.Indeterminate, IdentityVerificationReason.UnreadableResponse));
    }
}
