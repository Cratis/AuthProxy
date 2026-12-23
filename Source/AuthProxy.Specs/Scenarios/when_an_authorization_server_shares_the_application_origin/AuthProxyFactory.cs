// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Scenarios.when_an_authorization_server_shares_the_application_origin;

/// <summary>
/// Runs the production host with the application as the default service and an authorization server (Cratis Identity)
/// reached under its protocol prefixes on the same origin. Every prefix is its own service entry pointing at the same
/// server, because a service has one path prefix. The token, discovery and key documents are anonymous; the
/// authorization endpoint is not, so the proxy signs the person in before the server sees the request.
/// </summary>
public class AuthProxyFactory : WebApplicationFactory<Program>
{
    /// <summary>The tenant every request resolves to.</summary>
    public const string TenantId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    /// <summary>The host name of the authorization server.</summary>
    public const string AuthorizationServerHost = "identity.test";

    /// <summary>The host name of the application.</summary>
    public const string ApplicationHost = "application.test";

    /// <summary>The prefixes the authorization server answers for, with whether each is open to callers with no session.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> Prefixes = new Dictionary<string, string[]>
    {
        ["authorize"] = ["/connect/authorize"],
        ["token"] = ["/connect/token"],
        ["metadata"] = ["/.well-known/oauth-authorization-server"],
        ["discovery"] = ["/.well-known/openid-configuration"],
        ["keys"] = ["/.well-known/jwks"],
    };

    readonly string _pagesPath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

    /// <summary>Initializes a new instance of the <see cref="AuthProxyFactory"/> class.</summary>
    public AuthProxyFactory()
    {
        Directory.CreateDirectory(_pagesPath);
        File.WriteAllText(Path.Combine(_pagesPath, "select-provider.html"), "<html><body><h1>Select Provider</h1></body></html>");
        File.WriteAllText(Path.Combine(_pagesPath, "select-tenant.html"), "<html><body><h1>Select Tenant</h1></body></html>");
    }

    /// <summary>Gets the requests that reached a backend or frontend, by absolute URL.</summary>
    public List<Uri> Forwarded { get; } = [];

    /// <summary>Creates a client that does not follow redirects.</summary>
    /// <returns>The client.</returns>
    public HttpClient CreateTestClient() =>
        CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    /// <summary>
    /// Creates a request shaped like a browser navigating to a page.
    /// </summary>
    /// <param name="path">The path to request.</param>
    /// <returns>The request.</returns>
    public static HttpRequestMessage BrowserNavigation(string path) =>
        new(HttpMethod.Get, path) { Headers = { { "Sec-Fetch-Dest", "document" } } };

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing && Directory.Exists(_pagesPath))
        {
            Directory.Delete(_pagesPath, recursive: true);
        }
    }

    /// <inheritdoc/>
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        var settings = new Dictionary<string, string?>
        {
            [$"{C.AuthProxy.SectionKey}:Services:application:Default"] = bool.TrueString,
            [$"{C.AuthProxy.SectionKey}:Services:application:Backend:BaseUrl"] = $"http://{ApplicationHost}/",
            [$"{C.AuthProxy.SectionKey}:Services:application:Frontend:BaseUrl"] = $"http://{ApplicationHost}/",
            [$"{C.AuthProxy.SectionKey}:PagesPath"] = _pagesPath,
            [$"{C.AuthProxy.SectionKey}:TenantResolutions:0:Strategy"] = nameof(C.TenantSourceIdentifierResolverType.Specified),
            [$"{C.AuthProxy.SectionKey}:TenantResolutions:0:Options:TenantId"] = TenantId,
            [$"{C.Authentication.SectionKey}:OidcProviders:0:Name"] = "Provider One",
            [$"{C.Authentication.SectionKey}:OidcProviders:0:Authority"] = "https://login.example.com/one",
            [$"{C.Authentication.SectionKey}:OidcProviders:0:ClientId"] = "client-one",
            [$"{C.Authentication.SectionKey}:OidcProviders:1:Name"] = "Provider Two",
            [$"{C.Authentication.SectionKey}:OidcProviders:1:Authority"] = "https://login.example.com/two",
            [$"{C.Authentication.SectionKey}:OidcProviders:1:ClientId"] = "client-two",
        };

        foreach (var (name, paths) in Prefixes)
        {
            var key = $"{C.AuthProxy.SectionKey}:Services:identity-{name}";
            settings[$"{key}:PathPrefix"] = paths[0];
            settings[$"{key}:Frontend:BaseUrl"] = $"http://{AuthorizationServerHost}/";
            settings[$"{key}:Backend:BaseUrl"] = $"http://{AuthorizationServerHost}/";
            if (name != "authorize")
            {
                settings[$"{key}:AnonymousPaths:0"] = paths[0];
            }
        }

        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(settings));
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IStartupFilter, TestServerRequestTarget>();
            services.AddAuthentication(TestAuthHandler.Scheme)
                .AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(TestAuthHandler.Scheme, _ => { });
            services.AddSingleton<IHttpClientFactory>(new RecordingClientFactory(Forwarded));
        });
    }

    /// <summary>Never authenticates, which is a caller with no session.</summary>
    /// <param name="options">The options monitor.</param>
    /// <param name="logger">The logger factory.</param>
    /// <param name="encoder">The URL encoder.</param>
    public class TestAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        System.Text.Encodings.Web.UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        /// <summary>The scheme name.</summary>
        public const string Scheme = "TestScheme";

        /// <inheritdoc/>
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(AuthenticateResult.NoResult());
    }

    sealed class TestServerRequestTarget : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, continuation) =>
            {
                var request = context.Request;
                context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget =
                    (request.PathBase + request.Path).ToUriComponent() + request.QueryString.ToUriComponent();
                return continuation(context);
            });
            next(app);
        };
    }

    sealed class RecordingClientFactory(List<Uri> forwarded) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new Handler(forwarded));

        sealed class Handler(List<Uri> forwarded) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                forwarded.Add(request.RequestUri!);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"isAuthorized":true,"isAuthenticated":true}""", System.Text.Encoding.UTF8, "application/json") });
            }
        }
    }
}
