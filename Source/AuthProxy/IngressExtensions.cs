// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.AccessTokens;
using Cratis.AuthProxy.Admission;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.Authorization;
using Cratis.AuthProxy.BackendHops;
using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.ErrorPages;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.Identity;
using Cratis.AuthProxy.Ingress;
using Cratis.AuthProxy.Invites;
using Cratis.AuthProxy.KeyRing;
using Cratis.AuthProxy.Links;
using Cratis.AuthProxy.OnBehalfSessions;
using Cratis.AuthProxy.Registrations;
using Cratis.AuthProxy.Rehearsals;
using Cratis.AuthProxy.ReverseProxy;
using Cratis.AuthProxy.Tenancy;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy;

/// <summary>
/// Extension methods for registering ingress services and configuring the application pipeline
/// on <see cref="WebApplicationBuilder"/> and <see cref="WebApplication"/>.
/// </summary>
public static class IngressExtensions
{
    /// <summary>
    /// The host-level switch that inserts a forwarded-headers middleware of the host's own, ahead of
    /// everything this pipeline places.
    /// </summary>
    /// <remarks>
    /// Standard guidance for containerized ASP.NET images, and incompatible with declaring the boundary
    /// here: setting it has <c language="text">ConfigureWebDefaults</c> clear the known-proxy and known-network lists and
    /// call <c language="text">UseForwardedHeaders</c> before any application middleware — so the peer
    /// <see cref="TrustedProxyMiddleware"/> records is already the one the header replaced.
    /// </remarks>
    public const string ForwardedHeadersEnvironmentVariable = "ASPNETCORE_FORWARDEDHEADERS_ENABLED";

    /// <summary>
    /// Registers all <see cref="IOptions{T}"/> bindings for the ingress configuration sections
    /// and configures forwarded-headers handling.
    /// </summary>
    /// <param name="builder">The <see cref="WebApplicationBuilder"/> to configure.</param>
    /// <returns>The same <see cref="WebApplicationBuilder"/> for chaining.</returns>
    public static WebApplicationBuilder AddIngressConfiguration(this WebApplicationBuilder builder)
    {
        builder.Services
            .AddOptions<C.AuthProxy>()
            .BindConfiguration(C.AuthProxy.SectionKey)
            .ValidateDataAnnotations()
            .ValidateOnStart();

        builder.Services
            .AddOptions<C.Authentication>()
            .BindConfiguration(C.Authentication.SectionKey)
            .ValidateDataAnnotations()
            .ValidateOnStart();

        builder.Services
            .AddOptions<C.Ingress>()
            .BindConfiguration(C.Ingress.SectionKey)
            .ValidateDataAnnotations()
            .ValidateOnStart();

        builder.Services.AddBackendTls();
        builder.Services.AddSingleton<IValidateOptions<C.Ingress>, TrustedProxyConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.Ingress>, DeniedPathConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, IdentityVerificationConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, RoleAuthorityConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, ForwardedIdentitySigningConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, SessionConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, FreshAuthenticationConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, SignInCallbackHostConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, ClientCredentialsConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, TenantConfigurationValidator>();
        builder.Services.AddSingleton<ITrustedProxyPolicy, TrustedProxyPolicy>();

        // The forwarded-headers middleware and everything downstream that asks whether a request came through
        // the deployment's own infrastructure are configured from the one policy, so the boundary is stated
        // once and cannot be two different boundaries in two places.
        builder.Services
            .AddOptions<ForwardedHeadersOptions>()
            .Configure<ITrustedProxyPolicy>((options, policy) => policy.ApplyTo(options));

        // Stated once, for every client the factory will ever hand out, because the default primary handler
        // follows up to fifty redirects and every outbound call this proxy makes carries something a caller
        // supplied: a plaintext client secret, an invitation token, a forwarded client principal, a subject.
        // A 307 or 308 re-sends the method and the body to whatever address the answering service names, and
        // while SocketsHttpHandler drops Authorization across origins it never drops the body and never drops
        // a custom header — so the whole X-MS-CLIENT-PRINCIPAL set and every posted payload would travel with
        // it, to any host reachable from inside. Declared here, ahead of every AddHttpClient in the pipeline,
        // so a client that genuinely needs to follow a redirect can still say so with a primary handler of
        // its own and be the only one that does.
        builder.Services.ConfigureHttpClientDefaults(defaults => defaults.ConfigurePrimaryHttpMessageHandler(services => services.GetRequiredService<BackendTlsHttpClientPolicy>().CreateHandler()));

        builder.Services.AddHttpClient();
        builder.Services.AddSingleton<ITenantVerifier, TenantVerifier>();
        builder.Services.AddSingleton<IErrorPageProvider, ErrorPageProvider>();

        // Kestrel names itself in a Server header on every response it writes, including ones this proxy
        // wrote to say nothing at all. It is a per-server setting rather than a per-listener or per-response
        // one, so it cannot be cleared where a response is composed — the header is added at serialization
        // time, after every middleware has stopped touching it. Turned off here, unconditionally, because a
        // deployment closed to callers that present nothing must not answer the first question a scanner
        // asks; leaving it to some other feature's opt-in made it a property of whether a health port
        // happened to be configured.
        builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

        // The admission gate is a middleware UseIngress always places, so its services belong to the same
        // registration the pipeline itself is paired with. Registering them changes nothing for a deployment
        // that never opts in.
        builder.AddAdmission();

        // The same holds for the bearer-route gate: UseIngress always places it, and it hands every request on
        // untouched for a deployment that declares no bearer route.
        builder.AddBearerRoutes();
        builder.AddForwardedIdentitySigning();

        // The on-behalf gate is placed by UseIngress too, and is inert until the OnBehalf section is configured.
        builder.AddActingOnBehalf();

        // So is rehearsal selection, inert until the operator opens its lock.
        builder.AddRehearsals();

        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, KeyRingConfigurationValidator>();
        builder.Services.AddSingleton<IValidateOptions<C.AuthProxy>, CredentialBindingConfigurationValidator>();
        builder.Services
            .AddDataProtection()
            .ApplyConfiguredKeyRing(builder.Configuration);
        builder.Services.AddOptions<DataProtectionOptions>().Configure<IConfiguration>((options, configuration) =>
            options.ApplicationDiscriminator = CredentialBindingProtection.ApplicationName(configuration));

        return builder;
    }

    /// <summary>
    /// Configures the middleware pipeline: forwarded headers, static files, authentication,
    /// authorization, tenancy, invites, and the reverse proxy.
    /// Also maps the <c language="text">/.cratis/providers</c> endpoint and the per-provider login endpoints.
    /// </summary>
    /// <param name="app">The <see cref="WebApplication"/> to configure.</param>
    /// <returns>The same <see cref="WebApplication"/> for chaining.</returns>
    public static WebApplication UseIngress(this WebApplication app)
    {
        app.UseDeniedPathPrefixes();
        app.LogStartupWarnings();

        // Discover available page translations before any request headers reach the page provider.
        _ = app.Services.GetRequiredService<IErrorPageProvider>();
        app.UseRequestBoundary();
        app.UseStaticContent();
        app.UseCallerAuthentication();
        app.UseIdentityPipeline();

        app.MapIngressEndpoints();
        app.UseReverseProxy();

        return app;
    }

    static void LogStartupWarnings(this WebApplication app)
    {
        var trustedProxyPolicy = app.Services.GetRequiredService<ITrustedProxyPolicy>();
        if (trustedProxyPolicy.TrustsNoOne)
        {
            app.Logger.TrustedProxyBoundaryNotConfigured(
                nameof(C.TrustedProxyMode.Configured),
                $"{C.Ingress.SectionKey}:{nameof(C.Ingress.TrustedProxies)}",
                $"{C.Ingress.SectionKey}:{nameof(C.Ingress.Mode)}");
        }

        var allowedHosts = app.Services.GetRequiredService<IOptions<HostFilteringOptions>>().Value.AllowedHosts;
        foreach (var warning in SessionConfigurationWarnings.Describe(
            app.Services.GetRequiredService<IOptions<C.AuthProxy>>().Value.Session,
            allowedHosts ?? []))
        {
            app.Logger.SessionConfigurationWarning(warning);
        }

        app.WarnAboutUnscopedKeyRing();

        if (bool.TryParse(Environment.GetEnvironmentVariable(ForwardedHeadersEnvironmentVariable), out var hostHandlesForwardedHeaders)
            && hostHandlesForwardedHeaders)
        {
            app.Logger.ForwardedHeadersEnvironmentSwitchIsOn(
                ForwardedHeadersEnvironmentVariable,
                $"{C.Ingress.SectionKey}:{nameof(C.Ingress.Mode)}",
                $"{C.Ingress.SectionKey}:{nameof(C.Ingress.TrustedProxies)}");
        }
    }

    static void UseRequestBoundary(this WebApplication app)
    {
        app.UseSearchIndexingHeaders();

        // The explicit opt-in opens only this exact GET/HEAD path, before admission and authentication.
        // Management-listener isolation, when configured, has already run.
        app.UseMiddleware<SearchIndexingMiddleware>();

        // Who actually connected has to be recorded before the forwarded headers are applied, because
        // applying them replaces the answer with whatever the header claimed.
        app.UseMiddleware<TrustedProxyMiddleware>();
        app.UseForwardedHeaders();

        // Wraps everything after it, so the check sees the Set-Cookie headers of the whole response — the proxy's
        // own cookies and any a backend adds — as the response starts.
        app.UseMiddleware<SetCookieSizeMiddleware>();

        // Ahead of the pages map and the static files, because both are served before authentication by
        // design — a gate placed anywhere later would leave them public whatever it decided. It short-
        // circuits on its first line for every deployment that has not opted in.
        app.UseMiddleware<AdmissionMiddleware>();

        // Normalize the legacy selector before matching the authoritative endpoint, once, ahead of every
        // bearer reader. All later decisions use this captured disposition, not a second prefix matcher.
        app.UseMiddleware<LegacyServiceHeaderMiddleware>();
        app.UseRouting();
        app.Use((context, next) =>
        {
            var config = context.RequestServices.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue;
            ForwardedIdentityTenantHeader.Strip(context.Request.Headers, config);
            return AnonymousPaths.TryCaptureRouteDisposition(context, config.RequireCanonicalAnonymousPaths, app.Logger)
                ? next(context)
                : UniformDenial.Write(context);
        });

        // Still ahead of the pages, static files and authentication: a bearer route is answered here,
        // but a selected passthrough route leaves its backend-owned Authorization header untouched.
        app.UseMiddleware<BearerRouteMiddleware>();
    }

    static void UseStaticContent(this WebApplication app)
    {
        // Static files skip requests with an endpoint. Temporarily hide the selected endpoint so the YARP
        // catch-all cannot swallow bundled assets, then restore it on a miss without routing a second time.
        // The captured disposition remains available throughout, including while serving a static file.
        app.Use(async (context, next) =>
        {
            context.SetEndpoint(null);
            try
            {
                await next(context);
            }
            finally
            {
                AnonymousPaths.RestoreSelectedEndpoint(context);
            }
        });
        app.Map(WellKnownPaths.Pages, pagesApp => ConfigurePagesPipeline(pagesApp, app.Environment, app.Services.GetRequiredService<IOptionsMonitor<C.AuthProxy>>()));
        app.UseStaticFiles();
        app.Use((context, next) =>
        {
            AnonymousPaths.RestoreSelectedEndpoint(context);
            return next(context);
        });
    }

    static void UseCallerAuthentication(this WebApplication app)
    {
        app.UseAuthentication();
        app.UseMiddleware<BearerRouteAuthenticationMiddleware>();

        // Right after authentication so it can tell a session cookie that failed to become a ticket from an
        // absent one. It does nothing for a deployment that configures neither a cookie domain nor a name.
        app.UseMiddleware<SessionCookieHealingMiddleware>();
        app.UseWhen(
            context => context.GetEndpoint()?.Metadata.GetMetadata<LocalAuthenticationEndpoint>()?.IsLogout == true,
            logout => logout.UseMiddleware<LogoutMiddleware>());
        app.UseMiddleware<RequestAuthenticationMiddleware>();
        app.UseMiddleware<SelectProviderMiddleware>();
        app.UseMiddleware<LinkMiddleware>();

        // The invitation and registration flows are answered by their own middleware further down, and both
        // sit after this authorization step. Without releasing them from the catch-all route that matched
        // them, the default RequireAuthenticatedUser policy refuses them here and neither middleware ever
        // runs — the defect that made an invitation link answer with provider selection twice.
        app.UseMiddleware<ProxyOwnedFlowMiddleware>();
        app.UseAuthorization();
        app.UseMiddleware<AccessControlMiddleware>();
        app.UseMiddleware<FreshAuthenticationMiddleware>();
    }

    static void UseIdentityPipeline(this WebApplication app)
    {
        // Passthrough routes derive no identity or tenant. The same captured endpoint disposition that
        // bypassed bearer inspection also bypasses membership lookup, impersonation and identity resolution.
        app.UseWhen(context => !AnonymousPaths.PassesCallerAuthorization(context), identityApp =>
        {
            // After the deployment's gates, so an actor must be allowed in as themselves before acting as anybody,
            // and before tenant selection, tenancy and identity resolution, so all three see the represented user.
            identityApp.UseMiddleware<OnBehalfMiddleware>();

            // Refuse bound-credential conflicts before membership lookup and namespace selection.
            identityApp.UseMiddleware<CredentialBindingMiddleware>();
            identityApp.UseMiddleware<TenantSelectionMiddleware>();
            identityApp.UseMiddleware<CredentialBindingMiddleware>(true);
            identityApp.UseMiddleware<TenancyMiddleware>();
            identityApp.UseInviteMiddleware();
            identityApp.UseMiddleware<RegistrationMiddleware>();
            identityApp.UseMiddleware<IdentityMiddleware>();
            identityApp.UseMiddleware<InviteRedirectMiddleware>();
            identityApp.UseMiddleware<IdentityForwardingGuardMiddleware>();

            // Last, once the tenant is resolved and the caller is allowed in, so a rehearsal selection is confirmed in
            // the request's tenant and only for a caller who may be here at all.
            identityApp.UseMiddleware<RehearsalMiddleware>();
        });
    }

    static void WarnAboutUnscopedKeyRing(this WebApplication app)
    {
        var authProxy = app.Services.GetRequiredService<IOptions<C.AuthProxy>>().Value;
        if (!string.IsNullOrWhiteSpace(authProxy.CredentialBinding.Resource)) return;

        var configuredKeyRing = app.Configuration.GetSection(C.DataProtection.SectionKey).Exists()
            || !string.IsNullOrWhiteSpace(authProxy.DataProtectionKeysPath);
        if (configuredKeyRing) app.Logger.SharedKeyRingWithoutCredentialBinding();
    }

    static void MapIngressEndpoints(this WebApplication app)
    {
        // Returns a JSON array of all configured providers (OIDC + OAuth) used by the login page.
        app.MapGet(WellKnownPaths.Providers, (IOptionsMonitor<C.AuthProxy> config) =>
        {
            var current = config.CurrentValue.Authentication;

            var oidcProviders = current.OidcProviders.Select(OidcProviderScheme.ToProviderInfo);
            var oauthProviders = current.OAuthProviders.Select(OidcProviderScheme.ToProviderInfo);

            return Results.Json(oidcProviders.Concat(oauthProviders));
        })
        .AllowAnonymous();

        app.MapMethods(WellKnownPaths.Providers, [HttpMethods.Head], () => Results.Ok())
            .AllowAnonymous();

        // Mapped for every deployment that could ever use it, and for no other. A closed deployment where no
        // service declares client credentials would otherwise carry an endpoint that can only refuse — and a
        // refusal from it is still an answer, naming what is running. Removing it outright is not an option:
        // every other deployment's clients call it.
        if (app.Services.GetRequiredService<IAdmissionPolicy>()
            .DeclaresTokenEndpoint(app.Services.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue))
        {
            app.MapTokenEndpoint();
        }

        // Only a deployment that allow-lists a service carries the endpoint; otherwise there is nothing for it to grant.
        if (ProviderTokenGrantService.IsConfigured(app.Services.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue))
        {
            app.MapProviderTokenEndpoint();
        }

        // Initiates the challenge for the requested provider scheme.
        app.MapGet($"{WellKnownPaths.LoginPrefix}/{{scheme}}", (string scheme, HttpContext context, IOptionsMonitor<C.AuthProxy> proxyConfig, IOptionsMonitor<C.Authentication> authConfig, ITenantResolver tenantResolver) =>
            LoginChallenge.Begin(scheme, context, proxyConfig.CurrentValue, authConfig.CurrentValue, tenantResolver, writeBody: true))
        .AllowAnonymous()
        .WithMetadata(new LocalAuthenticationEndpoint(false));

        app.MapMethods($"{WellKnownPaths.LoginPrefix}/{{scheme}}", [HttpMethods.Head], (string scheme, HttpContext context, IOptionsMonitor<C.AuthProxy> proxyConfig, IOptionsMonitor<C.Authentication> authConfig, ITenantResolver tenantResolver) =>
            LoginChallenge.Begin(scheme, context, proxyConfig.CurrentValue, authConfig.CurrentValue, tenantResolver, writeBody: false))
        .AllowAnonymous()
        .WithMetadata(new LocalAuthenticationEndpoint(false));

        app.Map(WellKnownPaths.Logout, HandleLogout)
            .AllowAnonymous()
            .WithMetadata(new LocalAuthenticationEndpoint(true));
        app.Map(WellKnownPaths.LogoutCallback, HandleLogout)
            .AllowAnonymous()
            .WithMetadata(new LocalAuthenticationEndpoint(true));

        // Serves the bundled React login-selection SPA. Like every sign-in selection surface it refuses
        // to render framed — a framed login is clickjacking bait.
        var webRootPath = app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
        var indexHtmlPath = Path.Combine(webRootPath, "index.html");
        app.MapGet($"{WellKnownPaths.LoginPage}/{{**path}}", async context =>
        {
            FrameEmbedding.Deny(context);
            context.Response.ContentType = "text/html";
            await context.Response.SendFileAsync(indexHtmlPath);
        })
        .AllowAnonymous()
        .WithMetadata(new LocalAuthenticationEndpoint(false));
    }

    static Task HandleLogout(HttpContext context) => ActivatorUtilities.CreateInstance<LogoutMiddleware>(
        context.RequestServices, (RequestDelegate)(_ => Task.CompletedTask)).InvokeAsync(context);

    static void MapProviderTokenEndpoint(this WebApplication app)
    {
        app.MapPost(WellKnownPaths.ProviderTokens, async (HttpContext context, ProviderTokenGrantService grantService) =>
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            var result = await grantService.Grant(
                form["client_id"].FirstOrDefault(),
                form["client_secret"].FirstOrDefault(),
                form["provider"].FirstOrDefault(),
                form["subject"].FirstOrDefault(),
                context.RequestAborted);
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";
            return result.Succeeded
                ? Results.Json(new { access_token = result.AccessToken, token_type = "bearer" }, statusCode: result.StatusCode)
                : Results.Json(new { error = result.ErrorCode }, statusCode: result.StatusCode);
        })
        .AllowAnonymous();
    }

    static void MapTokenEndpoint(this WebApplication app)
    {
        app.MapPost(WellKnownPaths.Token, async (HttpContext context, ClientCredentialsGrantService grantService) =>
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            var result = await grantService.GrantAsync(
                form["grant_type"].FirstOrDefault(),
                form["service"].FirstOrDefault(),
                form["client_id"].FirstOrDefault(),
                form["client_secret"].FirstOrDefault(),
                form["refresh_token"].FirstOrDefault(),
                context.RequestAborted);

            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";

            return result.Succeeded
                ? Results.Json(
                    new
                    {
                        access_token = result.AccessToken,
                        token_type = result.TokenType,
                        expires_in = result.ExpiresIn,
                        refresh_token = result.RefreshToken,
                    },
                    statusCode: result.StatusCode)
                : Results.Json(
                    new
                    {
                        error = result.Error,
                        error_description = result.ErrorDescription,
                    },
                    statusCode: result.StatusCode);
        })
        .AllowAnonymous();
    }

    static void ConfigurePagesPipeline(IApplicationBuilder app, IWebHostEnvironment environment, IOptionsMonitor<C.AuthProxy> config)
    {
        var pagesContentTypeProvider = new FileExtensionContentTypeProvider();

        app.Run(async context =>
        {
            if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            var relativePath = context.Request.Path.Value?.TrimStart('/');
            if (string.IsNullOrWhiteSpace(relativePath))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            var assetPath = ResolvePageAssetPath(environment, config, relativePath);
            if (assetPath is null)
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            if (!pagesContentTypeProvider.TryGetContentType(assetPath, out var contentType))
            {
                contentType = "application/octet-stream";
            }

            context.Response.ContentType = contentType;

            if (HttpMethods.IsHead(context.Request.Method))
            {
                var fileInfo = new FileInfo(assetPath);
                context.Response.ContentLength = fileInfo.Length;
                return;
            }

            await context.Response.SendFileAsync(assetPath);
        });
    }

    static string? ResolvePageAssetPath(IWebHostEnvironment environment, IOptionsMonitor<C.AuthProxy> config, string relativePath)
    {
        foreach (var directory in GetCandidateDirectories(environment, config))
        {
            var directoryFullPath = Path.GetFullPath(directory);
            var candidateFullPath = Path.GetFullPath(Path.Combine(directoryFullPath, relativePath));
            var isWithinDirectory = candidateFullPath.StartsWith($"{directoryFullPath}{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                || string.Equals(candidateFullPath, directoryFullPath, StringComparison.OrdinalIgnoreCase);

            if (isWithinDirectory && File.Exists(candidateFullPath))
            {
                return candidateFullPath;
            }
        }

        return null;
    }

    static IEnumerable<string> GetCandidateDirectories(IWebHostEnvironment environment, IOptionsMonitor<C.AuthProxy> config)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var configuredPath = config.CurrentValue.PagesPath;
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            var resolvedConfiguredPath = Path.IsPathRooted(configuredPath)
                ? configuredPath
                : Path.Combine(environment.ContentRootPath, configuredPath);

            if (Directory.Exists(resolvedConfiguredPath) && seen.Add(resolvedConfiguredPath))
            {
                yield return resolvedConfiguredPath;
            }
        }

        var defaultPagesPath = Path.Combine(environment.ContentRootPath, "Pages");
        if (Directory.Exists(defaultPagesPath) && seen.Add(defaultPagesPath))
        {
            yield return defaultPagesPath;
        }
    }
}
