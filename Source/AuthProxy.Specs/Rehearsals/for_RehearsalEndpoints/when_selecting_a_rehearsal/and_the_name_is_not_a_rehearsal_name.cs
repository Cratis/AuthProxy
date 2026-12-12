// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

public class and_the_name_is_not_a_rehearsal_name
{
    [Theory]
    [InlineData("""{ "rehearsal": "Production" }""")]
    [InlineData("""{ "rehearsal": "main" }""")]
    [InlineData("""{ "rehearsal": "1staging" }""")]
    [InlineData("""{ "rehearsal": "staging environment" }""")]
    [InlineData("""{ "rehearsal": "a-name-that-is-far-longer-than-thirty-two" }""")]
    [InlineData("""{ "rehearsal": 1 }""")]
    [InlineData("{ }")]
    [InlineData("""[ "Staging" ]""")]
    public async Task should_refuse_the_request(string body)
    {
        var endpoints = new endpoints();
        var context = endpoints.Posting(body);

        await endpoints.TryHandle(context);

        context.Response.StatusCode.ShouldEqual(StatusCodes.Status400BadRequest);
        endpoints.Asked.ShouldBeFalse();
    }

    sealed class endpoints
    {
        readonly IRehearsalConfirmations _confirmations = Substitute.For<IRehearsalConfirmations>();
        readonly RehearsalEndpoints _endpoints;

        public endpoints()
        {
            var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
            monitor.CurrentValue.Returns(new C.AuthProxy { Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = true } } });
            var cookies = Rehearsals.given.rehearsal_cookies.For(monitor);
            var selectionLock = Rehearsals.given.selection_lock.For(monitor);
            _endpoints = new(monitor, cookies, _confirmations, new RehearsalResolver(monitor, cookies, _confirmations, selectionLock, Substitute.For<ILogger<RehearsalResolver>>()), selectionLock);
        }

        public bool Asked => _confirmations.ReceivedCalls().Any();

        public static DefaultHttpContext Posting(string json)
        {
            var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-id")], "aad")) };
            context.Request.Method = HttpMethods.Post;
            context.Request.Path = WellKnownPaths.SelectRehearsal;
            context.Request.ContentType = "application/json";
            context.Request.Body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json));
            context.Response.Body = new MemoryStream();
            return context;
        }

        public Task<bool> TryHandle(HttpContext context) => _endpoints.TryHandle(context);
    }
}
