// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.OnBehalfSessions.given;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver;

/// <summary>
/// During an on-behalf session the role authority is asked about the represented user, and told who is acting exactly
/// as the service's own <c language="text">/.cratis/me</c> is, with an assertion bound to the authority's own address.
/// The roles are the represented user's, and they are not remembered beyond the request.
/// </summary>
public class when_acting_on_behalf_of_somebody_with_a_role_authority : Specification
{
    const string AuthorityPath = "/.cratis/access/product/me";

    OnBehalfConfiguration _configuration;
    RespondingHttpMessageHandler _handler;
    IMemoryCache _memoryCache;
    IdentityDetailsResolver _resolver;
    DefaultHttpContext _context;

    void Establish()
    {
        _configuration = new();
        var service = _configuration.Value.Services[OnBehalfConfiguration.ServiceName];
        service.IdentityVerification = C.IdentityVerificationMode.BestEffort;
        service.RoleAuthorities = [new C.RoleAuthority { Name = "identity", Url = $"https://identity.internal{AuthorityPath}" }];

        _handler = new(HttpStatusCode.OK, /*lang=json,strict*/ "{\"isAuthenticated\":true,\"isAuthorized\":true,\"roles\":[\"Maintainer\"],\"details\":{}}");
        _memoryCache = Substitute.For<IMemoryCache>();
        _resolver = new IdentityDetailsResolver(
            _configuration.Monitor,
            _handler.AsFactory(),
            [],
            _memoryCache,
            Substitute.For<IIdentityAuthorizationCache>(),
            Substitute.For<ILogger<IdentityDetailsResolver>>(),
            Substitute.For<ForwardedIdentity.IForwardedIdentitySigner>());

        _context = new DefaultHttpContext { User = Sessions.ActorPrincipal() };
        _context.SetOnBehalf(new OnBehalfContext(Sessions.At(DateTimeOffset.UtcNow), Sessions.Represented(), "actor", new OnBehalfAttestations(_configuration.Monitor, TimeProvider.System)));
    }

    Task Because() => _resolver.Resolve(_context, Sessions.Represented(), Sessions.Tenant);

    [Fact] void should_ask_the_authority_last() => _handler.RequestedUris[^1].Host.ShouldEqual("identity.internal");
    [Fact] void should_present_the_represented_user() => _handler.LastHeaders[Headers.PrincipalId].ShouldEqual(Sessions.Represented().UserId);
    [Fact] void should_name_the_actor() => _handler.LastHeaders[Headers.OnBehalfActor].ShouldEqual("actor");
    [Fact] void should_bind_the_assertion_to_the_authority_address() => Claim(OnBehalfAttestationClaims.HttpUri).ShouldEqual(AuthorityPath);
    [Fact] void should_add_the_roles_of_the_represented_user() => ServiceRoles.For(_context, OnBehalfConfiguration.ServiceName).ShouldContainOnly(["Maintainer"]);
    [Fact] void should_not_remember_the_roles() => _memoryCache.DidNotReceive().CreateEntry(Arg.Any<object>());

    string Claim(string type) =>
        new JsonWebTokenHandler().ReadJsonWebToken(_handler.LastHeaders[Headers.OnBehalfAssertion]).Claims.Single(_ => _.Type == type).Value;
}
