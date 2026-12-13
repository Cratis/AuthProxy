// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Cratis.Arc.Identity;
using Microsoft.AspNetCore.DataProtection;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured.given;

/// <summary>
/// A deployment whose <c language="text">main</c> service has two role authorities, asked in order, beside a
/// <c language="text">reports</c> service that has none. Every endpoint answers by host, so a spec states only the
/// answer it is about, and every request is recorded in the order it was made.
/// </summary>
/// <remarks>
/// The authorization record is the real sealed one, so a spec can carry the cookie it wrote into a later request the way
/// a browser would.
/// </remarks>
public class a_resolver_with_role_authorities : when_identity_verification_is_required.given.a_required_verification_resolver
{
    protected const string ServiceHost = "backend.example.com";
    protected const string ReportsHost = "reports.example.com";
    protected const string IdentityHost = "identity.example.com";
    protected const string ExtraHost = "extra.example.com";

    protected static readonly string[] _sessionRoles = ["anonymous", "authenticated"];

    protected C.RoleAuthority _identity;
    protected C.RoleAuthority _extra;
    protected ConcurrentQueue<HttpRequestMessage> _requests;
    protected Dictionary<string, Func<HttpResponseMessage>> _answers;

    void Establish()
    {
        _config.Session.IdentityResultCacheDuration = TimeSpan.Zero;
        _identity = new C.RoleAuthority { Name = "identity", Url = $"https://{IdentityHost}/.cratis/access/product/me" };
        _extra = new C.RoleAuthority { Name = "extra", Url = $"https://{ExtraHost}/roles" };
        _service.RoleAuthorities = [_identity, _extra];
        _config.Services["reports"] = new C.Service
        {
            Backend = new C.ServiceEndpoint { BaseUrl = $"https://{ReportsHost}" },
            IdentityVerification = C.IdentityVerificationMode.BestEffort
        };

        _requests = new();
        _answers = new(StringComparer.Ordinal)
        {
            [ServiceHost] = () => Response(HttpStatusCode.OK, PositiveBody),
            [ReportsHost] = () => Response(HttpStatusCode.OK, PositiveBody),
            [IdentityHost] = () => Roles("Maintainer", "Reader"),
            [ExtraHost] = () => Roles("Reader", "Auditor")
        };
        _handler.Respond = (request, _, _) =>
        {
            _requests.Enqueue(request);
            return Task.FromResult(_answers[request.RequestUri!.Host]());
        };

        var configuration = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        configuration.CurrentValue.Returns(_ => _config);
        _authorizationCache = new IdentityAuthorizationCache(new EphemeralDataProtectionProvider(), configuration, Substitute.For<ILogger<IdentityAuthorizationCache>>());
        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(_handler, disposeHandler: false));
        _resolver = new IdentityDetailsResolver(configuration, clients, [], _memoryCache, _authorizationCache, _logger, Substitute.For<ForwardedIdentity.IForwardedIdentitySigner>());
    }

    /// <summary>
    /// Builds the positive identity envelope an authority answers.
    /// </summary>
    /// <param name="roles">The roles to answer.</param>
    /// <returns>The response.</returns>
    protected static HttpResponseMessage Roles(params string[] roles) =>
        Response(HttpStatusCode.OK, JsonSerializer.Serialize(new { isAuthenticated = true, isAuthorized = true, roles, details = new { } }));

    /// <summary>
    /// Resolves the caller in a fresh request.
    /// </summary>
    /// <param name="cookies">The cookies the request carries, as name=value pairs.</param>
    /// <returns>The request and its result.</returns>
    protected async Task<(DefaultHttpContext Context, IdentityProviderResult Result)> Resolve(params string[] cookies)
    {
        var context = new DefaultHttpContext();
        if (cookies.Length > 0)
        {
            context.Request.Headers.Cookie = string.Join("; ", cookies);
        }

        var result = await _resolver.Resolve(context, new ClientPrincipal { UserId = "user-1", UserRoles = _sessionRoles }, TenantId);
        return (context, result);
    }

    /// <summary>
    /// Gets the hosts asked, in order.
    /// </summary>
    /// <returns>The hosts.</returns>
    protected string[] HostsAsked() => [.. _requests.Select(_ => _.RequestUri!.Host)];

    /// <summary>
    /// Gets the request sent to a host.
    /// </summary>
    /// <param name="host">The host.</param>
    /// <returns>The last request sent to it.</returns>
    protected HttpRequestMessage RequestTo(string host) => _requests.Last(_ => _.RequestUri!.Host == host);

    /// <summary>
    /// Gets the sealed authorization cookie a response wrote, as a name=value pair.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <returns>The cookie.</returns>
    protected static string SealedCookieIn(HttpContext context) =>
        context.Response.Headers.SetCookie.Select(_ => _!.Split(';', 2)[0]).Single(_ => _.StartsWith($"{Cookies.IdentityAuthorization}=", StringComparison.Ordinal));

    /// <summary>
    /// Gets the roles the readable identity cookie carries.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <returns>The roles.</returns>
    protected static string[] ReadableCookieRoles(HttpContext context)
    {
        var cookie = context.Response.Headers.SetCookie.Select(_ => _!.Split(';', 2)[0]).Single(_ => _.StartsWith($"{Cookies.Identity}=", StringComparison.Ordinal));
        var value = Uri.UnescapeDataString(cookie.Split('=', 2)[1]);
        using var document = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(value)));
        return [.. document.RootElement.GetProperty("roles").EnumerateArray().Select(_ => _.GetString()!)];
    }
}
