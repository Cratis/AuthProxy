// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text.Json;
using Cratis.AuthProxy.Links;
using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.for_LinkSubjectExchanger.when_exchanging;

public class and_the_login_has_a_verified_address : Specification
{
    CapturingHandler _handler;
    LinkSubjectExchanger _exchanger;
    ClaimsPrincipal _principal;
    AuthenticationProperties _properties;
    LinkExchangeResult _result;

    void Establish()
    {
        _handler = new(HttpStatusCode.OK);
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(_handler, disposeHandler: false));
        var config = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        config.CurrentValue.Returns(new C.AuthProxy { Link = new C.Link { ExchangeUrl = "https://app.example/link" } });
        _exchanger = new(config, factory, Substitute.For<ILogger<LinkSubjectExchanger>>());
        _principal = new(new ClaimsIdentity(
            [new Claim("sub", "subject-1"), new Claim("email", "ada@example.com"), new Claim("email_verified", "true")],
            "github"));
        _properties = new();
        _properties.Items[LinkMiddleware.LinkTokenPropertyKey] = "one-time-token";
        _properties.WithConfirmingAccount();
    }

    async Task Because() => _result = await _exchanger.Exchange(_principal, _properties, "github");

    [Fact] void should_succeed() => _result.ShouldEqual(LinkExchangeResult.Success);

    [Fact] void should_send_the_address() => Body().GetProperty("email").GetString().ShouldEqual("ada@example.com");

    [Fact] void should_send_that_it_is_verified() => Body().GetProperty("emailVerified").GetBoolean().ShouldBeTrue();

    [Fact] void should_still_send_the_subject() => Body().GetProperty("subject").GetString().ShouldEqual("subject-1");

    JsonElement Body() => JsonElement.Parse(_handler.Body);

    sealed class CapturingHandler(HttpStatusCode status) : HttpMessageHandler
    {
        public string Body { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(status);
        }
    }
}
