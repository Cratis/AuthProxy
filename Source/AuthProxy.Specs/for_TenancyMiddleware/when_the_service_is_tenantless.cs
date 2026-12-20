// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Claims;

namespace Cratis.AuthProxy.for_TenancyMiddleware;

/// <summary>
/// A signed-in person without an organization reaches a tenantless service, such as the lobby under <c language="text">/lobby</c>,
/// with no tenant resolved or forwarded; the same person on the application's own paths is still refused.
/// </summary>
public class when_the_service_is_tenantless : Specification
{
    TenancyMiddleware _middleware;
    ITenantResolver _tenantResolver;
    IErrorPageProvider _errorPageProvider;
    DefaultHttpContext _toTheLobby;
    DefaultHttpContext _toTheApplication;
    int _nextCalls;

    void Establish()
    {
        var configuration = new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service>
            {
                ["application"] = new()
                {
                    Backend = new C.ServiceEndpoint { BaseUrl = "http://application.test/" },
                    Default = true,
                },
                ["lobby"] = new()
                {
                    Backend = new C.ServiceEndpoint { BaseUrl = "http://lobby.test/" },
                    PathPrefix = "/lobby",
                    Tenantless = true,
                },
            },
            TenantResolutions = [new C.TenantResolution { Strategy = C.TenantSourceIdentifierResolverType.Selection }],
        };

        var config = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        config.CurrentValue.Returns(configuration);

        _tenantResolver = Substitute.For<ITenantResolver>();
        _tenantResolver.TryResolve(Arg.Any<HttpContext>(), out Arg.Any<string>())
            .Returns(callInfo =>
            {
                callInfo[1] = string.Empty;
                return false;
            });
        _errorPageProvider = Substitute.For<IErrorPageProvider>();

        _middleware = new TenancyMiddleware(
            _ =>
            {
                _nextCalls++;
                return Task.CompletedTask;
            },
            config,
            _tenantResolver,
            Substitute.For<ITenantVerifier>(),
            _errorPageProvider,
            Substitute.For<ILogger<TenancyMiddleware>>());

        var signedIn = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "invitee")], "test"));
        _toTheLobby = new DefaultHttpContext { User = signedIn };
        _toTheLobby.Request.Path = "/lobby/api/invitations/user-setup";
        _toTheLobby.Request.Headers[Headers.TenantId] = "forged-tenant";

        _toTheApplication = new DefaultHttpContext { User = signedIn };
        _toTheApplication.Request.Path = "/lobbyist/api/plants";
    }

    async Task Because()
    {
        await _middleware.InvokeAsync(_toTheLobby);
        await _middleware.InvokeAsync(_toTheApplication);
    }

    [Fact] void should_serve_the_lobby_without_a_tenant() => _toTheLobby.Items[TenancyMiddleware.TenantIdItemKey].ShouldEqual(string.Empty);
    [Fact] void should_strip_a_tenant_the_caller_sent() => _toTheLobby.Request.Headers.ContainsKey(Headers.TenantId).ShouldBeFalse();
    [Fact] void should_only_pass_the_lobby_on() => _nextCalls.ShouldEqual(1);
    [Fact] void should_still_refuse_the_application_without_a_tenant() => _errorPageProvider.Received(1).WriteErrorPageAsync(_toTheApplication, WellKnownPageNames.NoOrganization, StatusCodes.Status403Forbidden, Arg.Any<IReadOnlyDictionary<string, string>?>());
    [Fact] void should_not_refuse_the_lobby() => _errorPageProvider.DidNotReceive().WriteErrorPageAsync(_toTheLobby, Arg.Any<string>(), Arg.Any<int>(), Arg.Any<IReadOnlyDictionary<string, string>?>());
}
