// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;
using Yarp.ReverseProxy.Transforms;

namespace Cratis.AuthProxy.Identity.for_InjectIdentityHeadersTransform;

/// <summary>
/// The roles a service's role sources added travel in <c language="text">x-ms-client-principal</c> beside the session's own,
/// to that service only.
/// </summary>
public class when_roles_were_added_for_the_routed_service : Specification
{
    RequestTransformContext _toPortal;
    RequestTransformContext _toReports;

    void Establish()
    {
        var roles = ServiceRoles.From([new("portal", ["Maintainer", "admin"])]);
        _toPortal = ContextFor("portal", roles);
        _toReports = ContextFor("reports", roles);
    }

    async Task Because()
    {
        var transform = new InjectIdentityHeadersTransform();
        await transform.ApplyAsync(_toPortal);
        await transform.ApplyAsync(_toReports);
    }

    [Fact] void should_forward_the_union_to_the_service_they_were_added_for() => Roles(_toPortal).ShouldContainOnly(["admin", "anonymous", "authenticated", "Maintainer"]);
    [Fact] void should_forward_only_the_session_roles_to_another_service() => Roles(_toReports).ShouldContainOnly(["admin", "anonymous", "authenticated"]);

    static string[] Roles(RequestTransformContext context)
    {
        ClientPrincipal.TryFromBase64(context.ProxyRequest.Headers.GetValues(Headers.Principal).Single(), out var principal).ShouldBeTrue();
        return [.. principal!.UserRoles];
    }

    static RequestTransformContext ContextFor(string service, ServiceRoles roles)
    {
        var identity = new ClaimsIdentity([new Claim("sub", "user-1"), new Claim(ClaimTypes.Role, "admin")], "Cookies");
        var context = new RequestTransformContext
        {
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) },
            ProxyRequest = new HttpRequestMessage(HttpMethod.Get, "https://service.local/api/test")
        };
        var route = new RouteModel(
            new RouteConfig
            {
                RouteId = $"{service}-route",
                ClusterId = $"{service}-cluster",
                Metadata = new Dictionary<string, string> { [ServiceSelection.RouteMetadataKey] = service },
                Match = new RouteMatch { Path = "/{**catch-all}" }
            },
            new ClusterState($"{service}-cluster"),
            HttpTransformer.Default);
        context.HttpContext.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(route), "proxied"));
        roles.AttachTo(context.HttpContext);
        return context;
    }
}
