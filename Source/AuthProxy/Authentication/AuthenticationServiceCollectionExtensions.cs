// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net.Http.Headers;
using System.Security.Claims;
using Cratis.AuthProxy.AccessTokens;
using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.Code;
using Cratis.AuthProxy.Invites;
using Cratis.AuthProxy.Links;
using Cratis.AuthProxy.SignInCallbacks;
using Cratis.AuthProxy.SignIns;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Identity.Abstractions;
using Microsoft.Identity.Web;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Extension methods for registering authentication services on <see cref="WebApplicationBuilder"/>.
/// </summary>
public static class AuthenticationServiceCollectionExtensions
{
    /// <summary>
    /// The <see cref="AuthenticationProperties"/> item key recording which provider scheme established the
    /// session. It is persisted into the authentication cookie on sign-in so a later RP-initiated logout can
    /// resolve the correct identity provider's end-session endpoint.
    /// </summary>
    public const string AuthenticationSchemeStateKey = "Cratis.AuthProxy.AuthenticationScheme";

    /// <summary>
    /// The <see cref="HttpContext.Items"/> key recording which authentication scheme the default scheme selected for
    /// the request: the session cookie, a client-credentials token, or a JWT bearer token.
    /// </summary>
    public const string SelectedSchemeItemKey = "Cratis.AuthProxy.SelectedAuthenticationScheme";

    /// <summary>
    /// The authentication-properties key a sign-in records the issuer it was validated against, which a canonical identity is attributed to.
    /// </summary>
    internal const string ValidatedIssuerStateKey = "Cratis.AuthProxy.ValidatedIssuer";

    /// <summary>
    /// Registers cookie authentication, all configured OIDC providers, all configured OAuth providers,
    /// and (optionally) JWT Bearer for machine-to-machine flows.
    /// </summary>
    /// <param name="builder">The <see cref="WebApplicationBuilder"/> to configure.</param>
    /// <returns>The same <see cref="WebApplicationBuilder"/> for chaining.</returns>
    public static WebApplicationBuilder AddIngressAuthentication(this WebApplicationBuilder builder)
    {
        builder.Services.TryAddSingleton(TimeProvider.System);
        var jwtSection = builder.Configuration.GetSection($"{C.Authentication.SectionKey}:JwtBearer");
        var hasJwtBearer = jwtSection.Exists();

        var sessionConfig = builder.Configuration
            .GetSection(C.Session.SectionKey)
            .Get<C.Session>() ?? new();

        var authBuilder = builder.Services
            .AddAuthentication(options =>
            {
                options.DefaultScheme = ClientCredentialsDefaults.CompositeAuthenticationScheme;
                options.DefaultChallengeScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                options.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            })
            .AddPolicyScheme(
                ClientCredentialsDefaults.CompositeAuthenticationScheme,
                ClientCredentialsDefaults.CompositeAuthenticationScheme,
                options => options.ForwardDefaultSelector = context => ResolveAuthenticationScheme(context, hasJwtBearer))
            .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options => ConfigureCookieOptions(options, sessionConfig))
            .AddScheme<AuthenticationSchemeOptions, ClientCredentialsBearerAuthenticationHandler>(
                ClientCredentialsDefaults.AuthenticationScheme,
                _ => { });

        // The name and the domain of the session cookie come from the bound options rather than from the
        // configuration read above, so the cookie, its sign-out and its cleanup all follow the one setting.
        builder.Services
            .AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
            .Configure<IOptionsMonitor<C.AuthProxy>>((options, config) => SessionCookie.Apply(options.Cookie, config.CurrentValue.Session));

        var authConfig = builder.Configuration
            .GetSection(C.Authentication.SectionKey)
            .Get<C.Authentication>() ?? new();

        RegisterOidcProviders(authBuilder, authConfig.OidcProviders);
        RegisterOAuthProviders(authBuilder, authConfig.OAuthProviders);

        RegisterIngressAuthenticationServices(builder.Services, authConfig.OidcProviders);

        if (jwtSection.Exists())
        {
            RegisterJwtBearer(builder.Services, authBuilder, jwtSection);
        }

        builder.Services.AddAuthorizationBuilder()
            .SetDefaultPolicy(new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .Build());

        return builder;
    }

    static void RegisterIngressAuthenticationServices(IServiceCollection services, IEnumerable<C.OidcProvider> providers)
    {
        var maximumCodeWindow = providers
            .Where(provider => provider.Type == C.OidcProviderType.Code)
            .Select(provider => provider.Code)
            .OfType<C.CodeSignIn>()
            .Select(settings => settings.Throttle.Window)
            .DefaultIfEmpty(TimeSpan.MaxValue)
            .Max();

        services.AddSingleton<ICodeChallengeStore>(serviceProvider =>
        {
            var configured = serviceProvider.GetRequiredService<IOptionsMonitor<C.Authentication>>().CurrentValue.CodeStatePath;
            var path = string.IsNullOrWhiteSpace(configured) ? Path.Combine(Path.GetTempPath(), "cratis-authproxy-code") : configured;
            return new FileCodeChallengeStore(path, serviceProvider.GetRequiredService<TimeProvider>(), maximumCodeWindow);
        });
        services.AddSingleton<ICodeDelivery, CodeDelivery>();
        services.AddSingleton<IProviderClaimsEnricher, GitHubMembershipClaimsEnricher>();
        services.AddSingleton<ClientCredentialsServiceResolver>();
        services.AddSingleton<ClientCredentialsVerifier>();
        services.AddSingleton<ClientCredentialsTokenProtector>();
        services.AddSingleton<ClientCredentialsGrantService>();
        services.AddSingleton<ProviderTokenGrantService>();
        services.AddSingleton<IEndSessionEndpointResolver, EndSessionEndpointResolver>();
        services.AddSingleton<ICanonicalIdentityResolver, CanonicalIdentityResolver>();
        services.AddSingleton<IValidateOptions<C.Authentication>, CanonicalIdentityConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.Authentication>, OAuthAuthorizationParametersConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.Authentication>, OidcAuthorizationParametersConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.Authentication>, OidcClientCredentialConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.AuthProxy>, CratisIdentityProfileConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.AuthProxy>, ProviderSessionConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.AuthProxy>, CodeProviderConfigurationValidator>();
        services.AddSingleton<IValidateOptions<C.AuthProxy>, ExpectedAccountConfigurationValidator>();
        services.AddSingleton<IExpectedAccountEnvelopeValidator, ExpectedAccountEnvelopeValidator>();
        services.AddSingleton<IExpectedAccountProtector, ExpectedAccountProtector>();
        services.AddOptions<C.AuthProxy>().ValidateOnStart();
        services.AddSingleton<IValidateOptions<C.Authentication>, ExternalTokenTenantBindingConfigurationValidator>();
        services.AddHostedService<ExternalTokenTenantBindingStartupReport>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ICredentialsLoader>(serviceProvider => new DefaultCredentialsLoader(serviceProvider.GetRequiredService<ILogger<DefaultCredentialsLoader>>()));
        services.TryAddSingleton<IOidcClientAssertions, OidcClientAssertions>();
        services.AddHttpClient(nameof(ClientCredentialsVerifier), client => client.Timeout = TimeSpan.FromSeconds(10));
    }

    static void RegisterJwtBearer(IServiceCollection services, AuthenticationBuilder authBuilder, IConfigurationSection jwtSection)
    {
        authBuilder.AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, options => ConfigureJwtBearerOptions(options, jwtSection));
        services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
        {
            var existing = options.Events.OnTokenValidated;
            options.Events.OnTokenValidated = async context =>
            {
                await existing(context);
                if (context.Result?.Succeeded == false) return;
                if (context.Principal?.Claims.Any(BearerTokenValidator.IsSenderConstrained) == true)
                {
                    context.Fail(BearerTokenValidator.SenderConstrainedTokenReason);
                    return;
                }

                var config = context.HttpContext.RequestServices.GetRequiredService<IOptionsMonitor<C.Authentication>>();
                ExternalTokenTenantBinding.Apply(context, config.CurrentValue.ExternalTokenTenantBinding);
            };
        });
    }

    static string ResolveAuthenticationScheme(HttpContext context, bool hasJwtBearer)
    {
        if (context.Items.TryGetValue(SelectedSchemeItemKey, out var selected) && selected is string selectedScheme)
        {
            return selectedScheme;
        }

        var scheme = SelectAuthenticationScheme(context, hasJwtBearer);
        context.Items[SelectedSchemeItemKey] = scheme;
        return scheme;
    }

    static string SelectAuthenticationScheme(HttpContext context, bool hasJwtBearer)
    {
        // On a server-selected passthrough route the bearer value belongs only to the backend.
        // Keep session authentication, but never inspect or validate that header at the proxy.
        if (AnonymousPaths.PassesCallerAuthorization(context))
        {
            return CookieAuthenticationDefaults.AuthenticationScheme;
        }

        // A gate decision is final. Missing state on a bearer route must also reach the handler's
        // fail-closed check, never cookie or JWT authentication. External credentials forward at the gate.
        var current = context.RequestServices.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue;
        if (IssuedBearerRouteCredential.Read(context) is not null
            || BearerRouteTable.TryMatch(context.Request.Path, current, out _))
        {
            return ClientCredentialsDefaults.AuthenticationScheme;
        }

        var authorization = context.Request.Headers.Authorization.ToString();
        if (RequestAuthentication.HasBearer(context.Request))
        {
            var token = authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                ? authorization["Bearer ".Length..].Trim()
                : string.Empty;
            var tokenProtector = context.RequestServices.GetRequiredService<ClientCredentialsTokenProtector>();
            if (tokenProtector.TryValidate(token, out var payload))
            {
                context.Items[ClientCredentialsDefaults.ValidatedTokenPayloadItemKey] = payload;
                return ClientCredentialsDefaults.AuthenticationScheme;
            }

            return hasJwtBearer
                ? JwtBearerDefaults.AuthenticationScheme
                : ClientCredentialsDefaults.AuthenticationScheme;
        }

        return CookieAuthenticationDefaults.AuthenticationScheme;
    }

    static void ConfigureJwtBearerOptions(JwtBearerOptions options, IConfigurationSection section)
    {
        section.Bind(options);
        options.BackchannelHttpHandler = new HttpClientHandler { UseCookies = false };
    }

    static void ConfigureCookieOptions(CookieAuthenticationOptions options, C.Session session)
    {
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;

        // Mark the cookie Secure whenever the request itself is HTTPS — the forwarded-headers middleware
        // makes this reflect the original scheme behind a TLS-terminating ingress — while still supporting
        // local HTTP development flows.
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;

        // The cookie itself stays session-scoped (no persistent Expires) — closing the browser ends the
        // session. The encrypted ticket additionally carries a bounded lifetime so even a browser session
        // that never closes must re-authenticate with the identity provider periodically; with sliding
        // expiration disabled (the default) that lifetime is absolute and activity cannot extend it.
        options.ExpireTimeSpan = session.Lifetime > TimeSpan.Zero ? session.Lifetime : C.Session.DefaultLifetime;
        options.SlidingExpiration = session.SlidingExpiration;

        var existingValidatePrincipal = options.Events.OnValidatePrincipal;
        options.Events.OnValidatePrincipal = async context =>
        {
            UserTokenSessions.Remember(context);
            await existingValidatePrincipal(context);
            if (context.Principal is not null)
            {
                await ValidateCanonicalSession(context);
            }

            if (context.Principal is not null)
            {
                await SessionProvider.Validate(context);
            }

            await UserTokenSessions.RenewRetention(context);
        };

        var existingSigningIn = options.Events.OnSigningIn;
        options.Events.OnSigningIn = async context =>
        {
            await existingSigningIn(context);
            await UserTokenSessions.Complete(context);
        };

        // After the new cookie is written, never before: a browser that signed in before the shared domain or the
        // new cookie name was configured still holds the old host-only copy. See SessionCookieHealing.
        var existingSignedIn = options.Events.OnSignedIn;
        options.Events.OnSignedIn = async context =>
        {
            await existingSignedIn(context);
            SessionCookieHealing.DeleteHostOnlyCopies(
                context.HttpContext,
                context.HttpContext.RequestServices.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue.Session);
        };

        var existingSigningOut = options.Events.OnSigningOut;
        options.Events.OnSigningOut = async context =>
        {
            await UserTokenSessions.Forget(context);
            await existingSigningOut(context);
        };

        // Redirect unauthenticated users to the provider selection page (multiple providers)
        // or directly to the single provider login endpoint.
        //
        // That redirect is an answer to a person in a browser. A frontend's fetch()/XHR call that hit an
        // expired session follows it transparently and reads the resulting login page as a plain 200 -
        // the conventional response.ok check passes, and the caller (a command POST, an identity poll)
        // either misreads the page as its expected JSON or never learns the session ended at all. The same
        // IsDocumentNavigation() classification TenantSelectionMiddleware and SelectProviderMiddleware
        // already use for their own refusals belongs here too: a caller that is not navigating gets the
        // refusal as a 401 it can act on, and only an actual browser navigation gets redirected.
        options.Events.OnRedirectToLogin = RedirectToLogin;
    }

    static async Task RedirectToLogin(RedirectContext<CookieAuthenticationOptions> ctx)
    {
        if (!ctx.HttpContext.IsDocumentNavigation())
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        var authConfig = ctx.HttpContext.RequestServices
            .GetRequiredService<IOptionsMonitor<C.Authentication>>()
            .CurrentValue;

        var returnUrl = ctx.HttpContext.IsAuthenticationBootstrap()
            ? "/"
            : ctx.HttpContext.GetPathAndQuery();

        if (authConfig.TotalProviderCount > 1)
        {
            ctx.Response.Redirect($"{WellKnownPaths.LoginPage}?returnUrl={Uri.EscapeDataString(returnUrl)}");
            return;
        }

        if (authConfig.OidcProviders.Count == 1)
        {
            var scheme = OidcProviderScheme.FromName(authConfig.OidcProviders[0].Name);
            ctx.Response.Redirect($"{WellKnownPaths.LoginPrefix}/{scheme}?returnUrl={Uri.EscapeDataString(returnUrl)}");
            return;
        }

        if (authConfig.OAuthProviders.Count == 1)
        {
            var scheme = OidcProviderScheme.FromName(authConfig.OAuthProviders[0].Name);
            ctx.Response.Redirect($"{WellKnownPaths.LoginPrefix}/{scheme}?returnUrl={Uri.EscapeDataString(returnUrl)}");
            return;
        }

        // No providers configured — return 500 with diagnostic message
        ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
        await ctx.Response.WriteAsync(
            "Authentication is not configured. " +
            "Please configure at least one OIDC or OAuth provider (GitHub, Microsoft, Google, Apple) " +
            "via environment variables or application configuration.");
    }

    static void RegisterOidcProviders(AuthenticationBuilder authBuilder, IList<C.OidcProvider> providers)
    {
        // The registration and every reader of the bound options see the same Cratis Identity profile defaults.
        CratisIdentityProfile.ApplyDefaults(providers);
        authBuilder.Services.PostConfigure<C.Authentication>(authentication => CratisIdentityProfile.ApplyDefaults(authentication.OidcProviders));

        foreach (var provider in providers)
        {
            var scheme = OidcProviderScheme.FromName(provider.Name);
            var capturedProvider = provider;
            if (provider.Type == C.OidcProviderType.Code)
            {
                RegisterCodeProvider(authBuilder, capturedProvider, scheme);
                continue;
            }

            authBuilder.AddOpenIdConnect(scheme, options =>
            {
                ConfigureOidcOptions(options, capturedProvider, scheme);
                options.Events = CreateOidcEvents(capturedProvider, scheme);
            });

            if (CratisIdentityProfile.AppliesTo(capturedProvider))
            {
                // Registered after AddOpenIdConnect so it runs after the framework has built the back channel.
                authBuilder.Services.PostConfigure<OpenIdConnectOptions>(scheme, options => CratisIdentityProfile.UseVerifiedDiscovery(options, capturedProvider));
            }
        }
    }

    static void RegisterCodeProvider(AuthenticationBuilder authBuilder, C.OidcProvider provider, string scheme)
    {
        authBuilder.AddRemoteScheme<CodeAuthenticationOptions, CodeAuthenticationHandler>(scheme, provider.Name, options =>
        {
            options.Provider = provider;
            options.Issuer = provider.Code?.Issuer ?? string.Empty;
            options.CallbackPath = $"/signin-{scheme}";
            options.CorrelationCookie.SameSite = SameSiteMode.Lax;
            options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
            options.CorrelationCookie.Path = "/";
            options.Events = new RemoteAuthenticationEvents
            {
                OnRemoteFailure = RemoteAuthenticationFailureHandler.HandleRemoteFailure,
                OnAccessDenied = RemoteAuthenticationFailureHandler.HandleAccessDenied,
                OnTicketReceived = context => HandleTicketReceived(
                    context,
                    () => CanonicalSessionRegistrationFingerprint.Create(scheme, provider, (CodeAuthenticationOptions)context.Options),
                    provider.CanonicalIdentity,
                    "code",
                    OidcProviderGating.CreateAdmission(provider) ?? (principal => VerifiedEmailGate.IsSatisfied(principal, "email", "email_verified", false))),
            };
        });

        authBuilder.Services.AddOptions<CodeAuthenticationOptions>(scheme).PostConfigure<IDataProtectionProvider>((options, dataProtection) =>
        {
            options.SignInScheme ??= CookieAuthenticationDefaults.AuthenticationScheme;
            options.StateDataFormat = new PropertiesDataFormat(dataProtection.CreateProtector(typeof(CodeAuthenticationHandler).FullName!, scheme, "v1"));
        });
    }

    static void ConfigureOidcOptions(OpenIdConnectOptions options, C.OidcProvider provider, string scheme)
    {
        options.BackchannelHttpHandler = new HttpClientHandler { UseCookies = false };
        options.Authority = provider.Authority;
        options.ClientId = provider.ClientId;
        options.ClientSecret = provider.UsesClientAssertion ? null : provider.ClientSecret;
        options.ResponseType = "code";

        if (AadMultiTenantIssuer.IsMultiTenantAuthority(provider.Authority))
        {
            // A multi-tenant Microsoft authority publishes the literal issuer template
            // "{tenantid}/v2.0" in its metadata, so the default issuer comparison rejects every
            // token. Validate against the tenant the token itself names instead.
            options.TokenValidationParameters.IssuerValidator = AadMultiTenantIssuer.Validate;
        }

        // The handler's default response mode is form_post, which has the provider hand the
        // authorization code back in a cross-site POST — and browsers do not attach SameSite=Lax
        // cookies to a cross-site POST, so the callback arrived without its correlation cookie and
        // every OIDC handshake died with "Correlation failed" (the #104 sign-in loop). The code
        // flow's standard query response mode returns the code in a top-level GET redirect, which
        // Lax cookies do accompany — the handshake completes without weakening the cookies to
        // SameSite=None. Providers that mandate form_post (e.g. Apple with name/email scopes) opt
        // back in per provider, which also switches their handshake cookies to None+Secure below.
        options.ResponseMode = OpenIdConnectResponseMode.Query;
        options.GetClaimsFromUserInfoEndpoint = true;
        if (provider.CanonicalIdentity is not null)
        {
            // Canonical providers select one exact protocol claim name. Preserve those names instead
            // of applying the legacy WS-* inbound mapping; noncanonical providers remain unchanged.
            options.MapInboundClaims = false;
        }

        options.Scope.Add("openid");
        options.Scope.Add("profile");
        options.Scope.Add("email");

        foreach (var scope in provider.Scopes)
        {
            options.Scope.Add(scope);
        }

        OidcProviderGating.MapVerifiedEmailClaims(options, provider);

        if (CratisIdentityProfile.AppliesTo(provider))
        {
            CratisIdentityProfile.Configure(options, provider);
        }

        options.CallbackPath = $"/signin-{scheme}";

        // Lax + SameAsRequest keeps the handshake cookies flowing across the provider redirect,
        // marks them Secure whenever the site runs on HTTPS, and still supports local HTTP
        // development callback flows.
        options.CorrelationCookie.SameSite = SameSiteMode.Lax;
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.NonceCookie.SameSite = SameSiteMode.Lax;
        options.NonceCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;

        // Keep the transient handshake cookies at the root path (they otherwise default to the
        // callback path) so the browser sends them on the logout request and they can be cleared
        // there instead of accumulating from abandoned sign-in attempts.
        options.CorrelationCookie.Path = "/";
        options.NonceCookie.Path = "/";

        if (provider.ResponseMode == C.OidcResponseMode.FormPost)
        {
            // A form_post callback is a cross-site POST, and only SameSite=None cookies travel with
            // one — which in turn requires Secure. A provider configured for form_post therefore
            // trades the Lax hardening for a working handshake; the default query mode keeps Lax.
            options.ResponseMode = OpenIdConnectResponseMode.FormPost;
            options.CorrelationCookie.SameSite = SameSiteMode.None;
            options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
            options.NonceCookie.SameSite = SameSiteMode.None;
            options.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;
        }
    }

    static OpenIdConnectEvents CreateOidcEvents(C.OidcProvider provider, string scheme)
    {
        return new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = context =>
            {
                // Configured parameters go first so the framework's fresh-authentication values always win.
                OidcProviderGating.ApplyAuthorizationParameters(context.ProtocolMessage, provider);

                // Then this one sign-in's own hints, which a deployment-wide static parameter must not outrank:
                // steering the provider to one account is the whole point of a hand-off.
                OidcProviderGating.ApplyPerRequestParameters(context.ProtocolMessage, context.Properties);
                if (FreshAuthenticationChallenge.TryGetMaxAge(context.Properties, out var maxAge))
                {
                    context.ProtocolMessage.Prompt = "login";
                    context.ProtocolMessage.MaxAge = ((int)maxAge.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                return Task.CompletedTask;
            },
            OnTokenValidated = async context =>
            {
                context.Properties.Items[ValidatedIssuerStateKey] = context.SecurityToken.Issuer;
                var validatedClaims = context.SecurityToken?.Claims ?? [];
                if (!FreshAuthenticationChallenge.ValidateOidc(validatedClaims, context.Properties, FreshAuthenticationChallenge.Now(context.HttpContext)))
                {
                    FreshAuthenticationChallenge.Reject(context.HttpContext, context.Properties);
                    context.HandleResponse();
                    return;
                }
                await VerifiedUpstreamClaims.Capture(context, scheme, CratisIdentityProfile.AppliesTo(provider));
            },
            OnTokenResponseReceived = UserTokenSessions.Capture,
            OnAuthorizationCodeReceived = context => provider.UsesClientAssertion
                ? OidcClientAuthentication.Apply(context.HttpContext, scheme, provider, context.Options, context.TokenEndpointRequest!)
                : Task.CompletedTask,
            OnPushAuthorization = async context =>
            {
                if (provider.UsesClientAssertion)
                {
                    await OidcClientAuthentication.Apply(context.HttpContext, scheme, provider, context.Options, context.ProtocolMessage);
                    context.HandleClientAuthentication();
                }
            },
            OnRemoteFailure = RemoteAuthenticationFailureHandler.HandleRemoteFailure,
            OnAccessDenied = RemoteAuthenticationFailureHandler.HandleAccessDenied,
            OnTicketReceived = context => HandleTicketReceived(
                context,
                () => CanonicalSessionRegistrationFingerprint.Create(
                    scheme,
                    provider,
                    (OpenIdConnectOptions)context.Options),
                provider.CanonicalIdentity,
                "oidc",
                OidcProviderGating.CreateAdmission(provider))
        };
    }

    static void RegisterOAuthProviders(AuthenticationBuilder authBuilder, IList<C.OAuthProvider> providers)
    {
        foreach (var provider in providers)
        {
            var scheme = OidcProviderScheme.FromName(provider.Name);
            var capturedProvider = provider;

            authBuilder.AddOAuth(scheme, options =>
            {
                ConfigureOAuthOptions(options, capturedProvider, scheme);
                options.Events = CreateOAuthEvents(capturedProvider, scheme);
            });
        }
    }

    static void ConfigureOAuthOptions(OAuthOptions options, C.OAuthProvider provider, string scheme)
    {
        options.BackchannelHttpHandler = new HttpClientHandler { UseCookies = false };
        options.AuthorizationEndpoint = provider.AuthorizationEndpoint;
        options.TokenEndpoint = provider.TokenEndpoint;
        options.UserInformationEndpoint = provider.UserInformationEndpoint;
        options.ClientId = provider.ClientId;
        options.ClientSecret = provider.ClientSecret;
        options.CallbackPath = $"/signin-{scheme}";

        // The provider's access and refresh tokens stay out of the session cookie. Nothing in the proxy
        // reads them back from it, and they are the largest items a ticket can carry, and a bigger session
        // cookie pushes the sign-in callback's response headers toward an ingress's header buffer limit (#225).
        options.SaveTokens = false;

        // Lax + SameAsRequest keeps the handshake cookie flowing across the provider redirect,
        // marks it Secure whenever the site runs on HTTPS, and still supports local HTTP
        // development callback flows.
        options.CorrelationCookie.SameSite = SameSiteMode.Lax;
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;

        // Keep the transient correlation cookie at the root path (it otherwise defaults to the
        // callback path) so the browser sends it on the logout request and it can be cleared there
        // instead of accumulating from abandoned sign-in attempts.
        options.CorrelationCookie.Path = "/";

        foreach (var scope in provider.Scopes)
        {
            options.Scope.Add(scope);
        }

        foreach (var mapping in provider.ClaimMappings)
        {
            options.ClaimActions.MapJsonKey(mapping.Key, mapping.Value);
        }

        foreach (var parameter in provider.AuthorizationParameters)
        {
            options.AdditionalAuthorizationParameters.Add(parameter.Key, parameter.Value);
        }
    }

    /// <summary>
    /// Sets the authorization request's prompt, replacing a static one from the provider's authorization parameters
    /// instead of sending the parameter twice — the same override order OIDC providers follow.
    /// </summary>
    /// <param name="redirectUri">The authorization request URL.</param>
    /// <param name="prompt">The prompt to send.</param>
    /// <returns>The authorization request URL with exactly one prompt.</returns>
    static string WithPrompt(string redirectUri, string prompt)
    {
        var uri = new Uri(redirectUri);
        var query = QueryHelpers.ParseQuery(uri.Query);
        if (!query.Remove("prompt"))
        {
            return QueryHelpers.AddQueryString(redirectUri, "prompt", prompt);
        }

        var withoutQuery = uri.GetLeftPart(UriPartial.Path);
        var rebuilt = QueryHelpers.AddQueryString(withoutQuery, query.SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value))));
        return QueryHelpers.AddQueryString(rebuilt, "prompt", prompt);
    }

    static OAuthEvents CreateOAuthEvents(C.OAuthProvider provider, string scheme)
    {
        return new OAuthEvents
        {
            // GitHub is the one OAuth provider whose authorization vocabulary AuthProxy knows: it steers account
            // selection with `login`, not `login_hint`, and shows its account picker for `prompt=select_account`.
            // Every other OAuth provider is left exactly as it was — guessing a parameter name there is a silent
            // protocol error, not a hint.
            OnRedirectToAuthorizationEndpoint = context =>
            {
                var redirectUri = context.RedirectUri;
                if (provider.Type == C.OidcProviderType.GitHub)
                {
                    if (LoginHintChallenge.TryGet(context.Properties, out var hint))
                    {
                        redirectUri = QueryHelpers.AddQueryString(redirectUri, "login", hint);
                    }

                    if (LoginHintChallenge.SelectAccountRequested(context.Properties))
                    {
                        redirectUri = WithPrompt(redirectUri, "select_account");
                    }
                }

                context.Response.Redirect(redirectUri);
                return Task.CompletedTask;
            },
            OnCreatingTicket = async ctx =>
            {
                var request = new HttpRequestMessage(HttpMethod.Get, ctx.Options.UserInformationEndpoint);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.AccessToken);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                request.Headers.UserAgent.Add(new ProductInfoHeaderValue("Cratis-AuthProxy", "1.0"));

                var response = await ctx.Backchannel.SendAsync(request, ctx.HttpContext.RequestAborted);
                response.EnsureSuccessStatusCode();

                using var user = JsonDocument.Parse(
                    await response.Content.ReadAsStringAsync(ctx.HttpContext.RequestAborted));
                ctx.RunClaimActions(user.RootElement);

                await EnrichProviderClaims(ctx, provider);
                UserTokenSessions.Capture(ctx, provider);

                if (ShouldFetchVerifiedOAuthEmail(provider, ctx.Properties))
                {
                    await AddVerifiedOAuthEmail(ctx, provider);
                }
            },
            OnRemoteFailure = RemoteAuthenticationFailureHandler.HandleRemoteFailure,
            OnAccessDenied = RemoteAuthenticationFailureHandler.HandleAccessDenied,
            OnTicketReceived = context => HandleTicketReceived(
                context,
                () => CanonicalSessionRegistrationFingerprint.Create(
                    scheme,
                    provider,
                    (OAuthOptions)context.Options),
                provider.CanonicalIdentity,
                "oauth")
        };
    }

    /// <summary>
    /// Adds any provider-specific claims that do not come from the user-information endpoint.
    /// </summary>
    /// <param name="context">The ticket-creation context.</param>
    /// <param name="provider">The provider completing the sign-in.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    /// <remarks>
    /// Runs after <c language="text">RunClaimActions</c>, on the identity that is about to be signed into the cookie, so
    /// what an enricher adds is persisted with the session and travels with every later request — no
    /// second call to the provider, and nothing to re-fetch. An enricher that has nothing to contribute for
    /// this provider is not called at all, so a deployment with no such provider pays for none of this.
    /// </remarks>
    static async Task EnrichProviderClaims(OAuthCreatingTicketContext context, C.OAuthProvider provider)
    {
        if (context.Identity is null || string.IsNullOrEmpty(context.AccessToken))
        {
            return;
        }

        var enrichers = context.HttpContext.RequestServices.GetServices<IProviderClaimsEnricher>();

        foreach (var enricher in enrichers.Where(_ => _.CanEnrich(provider)))
        {
            await enricher.Enrich(
                context.Identity,
                provider,
                context.Backchannel,
                context.AccessToken,
                context.HttpContext.RequestAborted);
        }
    }

    /// <summary>
    /// Shared provider-callback handler. In the session-preserving link flow it captures the freshly
    /// authenticated subject and posts it to the application <em>without</em> signing the new identity in,
    /// so the user's primary session is preserved; otherwise it is a genuine sign-in — a logged-out user has
    /// completed an identity-provider login and a fresh session is about to be established — so it records the
    /// authenticating provider scheme for later RP-initiated logout, notifies the application of the sign-in,
    /// and applies the tenant post-authentication redirect resolution used by
    /// the normal login flow.
    /// </summary>
    /// <param name="context">The ticket-received context.</param>
    /// <param name="createRegistrationFingerprint">Creates the fingerprint that binds a canonical session to its provider registration.</param>
    /// <param name="canonicalIdentity">The canonical identity contract configured for the provider, when present.</param>
    /// <param name="protocolAssurance">The assurance AuthProxy derives from the successful provider protocol.</param>
    /// <param name="admission">An optional check the callback principal must pass before anything else happens; a refusal fails like a remote failure.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    /// <remarks>
    /// This handler only runs when a provider callback delivers a fresh ticket — that is, on the exact
    /// logged-out to signed-in transition. A request that reuses an existing session cookie never reaches it,
    /// so a sign-in is notified once per real sign-in and never on ordinary proxied traffic.
    /// </remarks>
    static async Task HandleTicketReceived(
        TicketReceivedContext context,
        Func<string> createRegistrationFingerprint,
        C.CanonicalIdentity? canonicalIdentity,
        string protocolAssurance,
        Func<ClaimsPrincipal?, bool>? admission = null)
    {
        ClearLeftoverCookies(context);

        // Refuse before any side effect (link, invitation, notification, session) can happen.
        if (admission is not null && !admission(context.Principal))
        {
            context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger(typeof(OidcProviderGating).FullName!)
                .VerifiedEmailRequired(context.Scheme.Name);
            await RemoteAuthenticationFailureHandler.RefuseTicket(context, "Verified e-mail is required.");
            return;
        }

        var canonicalResolution = ResolveFreshCanonicalIdentity(context);
        var route = TicketReceivedPolicy.Route(canonicalResolution, context.Properties);
        if (route == TicketReceivedRoute.Fail)
        {
            await RemoteAuthenticationFailureHandler.RefuseTicket(context, "Canonical federated identity could not be resolved.");
            return;
        }

        // Still before any side effect: a hand-off that named the account it expects must not become a session for
        // another one. Fails closed — a binding with no canonical identity to compare against is not a match.
        if (ExpectedAccountBinding.TryRead(context.Properties, out var expectedAccount))
        {
            if (!ExpectedAccountBinding.Matches(expectedAccount!, canonicalResolution.Identity))
            {
                await ExpectedAccountMismatch.Answer(context, expectedAccount!, canonicalResolution.Identity);
                return;
            }

            ExpectedAccountBinding.Clear(context.Properties);
            context.HttpContext.Response.Cookies.Delete(Cookies.ExpectedAccount, new CookieOptions { Path = "/" });
        }

        // The hint steered one authorization request and has no business in the session cookie: it is usually an
        // e-mail address, and nothing reads it after the handshake.
        LoginHintChallenge.Clear(context.Properties);

        if (canonicalResolution.Principal is not null)
        {
            context.Principal = canonicalResolution.Principal;
        }

        if (TicketReceivedPolicy.RecordsProtocolAssurance(canonicalResolution, canonicalIdentity))
        {
            AddProtocolAssurance(context.Principal!, canonicalIdentity!.AssuranceClaimType, protocolAssurance);
        }

        if (route == TicketReceivedRoute.CompleteLink)
        {
            await LinkCallbackCompletion.Complete(context, context.Properties);
            return;
        }

        if (TicketReceivedPolicy.RecordsRegistrationFingerprint(canonicalResolution))
        {
            context.Properties!.Items[CanonicalSessionRegistrationFingerprint.StateKey] = createRegistrationFingerprint();
        }

        await CompleteSignIn(context, protocolAssurance == "oidc", protocolAssurance == "oidc" || protocolAssurance == "code");
    }

    static CanonicalIdentityResolution ResolveFreshCanonicalIdentity(TicketReceivedContext context)
    {
        var canonicalIdentityResolver = context.HttpContext.RequestServices.GetRequiredService<ICanonicalIdentityResolver>();
        string? validatedIssuer = null;
        context.Properties?.Items.TryGetValue(ValidatedIssuerStateKey, out validatedIssuer);
        var canonicalResolution = canonicalIdentityResolver.Resolve(
            context.Principal,
            context.Scheme.Name,
            validatedIssuer,
            isFreshAuthentication: true);
        context.Properties?.Items.Remove(ValidatedIssuerStateKey);
        context.Properties?.Items.Remove(CanonicalSessionRegistrationFingerprint.StateKey);
        return canonicalResolution;
    }

    static void ClearLeftoverCookies(TicketReceivedContext context)
    {
        // A completed handshake is the one moment every leftover transient sign-in cookie is both visible
        // (this is the callback path, where legacy path-scoped stragglers still flow) and safe to remove —
        // the handshake they belonged to is either this one, already consumed, or abandoned. Clearing them
        // here means one successful sign-in heals a browser poisoned by earlier half-cleared sessions.
        // The deployment-configured additional cookies ride the same sweep: a stale foreign session cookie
        // (say, one another proxy scoped to the parent domain) is just as poisonous as a leftover handshake
        // cookie, so a successful sign-in heals the browser of those too.
        TransientAuthenticationCookies.Clear(context.HttpContext);
        var logout = context.HttpContext.RequestServices.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue.Logout;
        AdditionalLogoutCookies.Clear(context.HttpContext, logout.AdditionalCookies);
    }

    static async Task CompleteSignIn(TicketReceivedContext context, bool oidc, bool provesFreshness)
    {
        var services = context.HttpContext.RequestServices;
        var globalSession = services.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue.Session;
        var authentication = services.GetRequiredService<IOptionsMonitor<C.Authentication>>().CurrentValue;
        SessionLifetimePolicy.Resolve(globalSession, authentication, context.Scheme.Name)
            .Apply(context.Properties!, services.GetRequiredService<TimeProvider>());

        // A non-link ticket means a real sign-in is completing. Record which provider established this session so
        // a later RP-initiated logout can target the correct identity provider's end-session endpoint (persisted
        // into the auth cookie by the RemoteAuthenticationHandler that signs the ticket in), and notify the
        // application of the sign-in — scoped here to the logged-out to signed-in transition rather than every
        // proxied request. The notification never throws, so a notification failure can never break the sign-in.
        // The same scheme is also recorded as a claim on the session itself, so an account from a provider without
        // canonical identity is named by the provider it signed in with.
        SessionProvider.Stamp(context.Principal!, context.Properties, context.Scheme.Name);
        SessionStart.Stamp(context.Properties!, services.GetRequiredService<TimeProvider>().GetUtcNow());
        FreshAuthenticationChallenge.Stamp(context.Principal!, context.Properties!, provesFreshness);
        BrowserSessionEvidence.Stamp(context.HttpContext, context.Principal!, context.Properties!, oidc ? context.Scheme.Name : null);
        context.Properties?.Items.TryAdd(AuthenticationSchemeStateKey, context.Scheme.Name);
        var notifier = context.HttpContext.RequestServices.GetRequiredService<ISignInNotifier>();
        await notifier.Notify(context.HttpContext, context.Principal, context.Scheme.Name);

        // A service that declares a sign-in callback is told too, in the background and without ever failing the sign-in.
        context.HttpContext.RequestServices.GetRequiredService<ISignInCallbackDispatcher>()
            .SignedIn(context.HttpContext, context.Principal!, context.Scheme.Name, context.Properties);

        // A callback answering a pending invitation's own challenge completes the invitation here, on the
        // callback itself, so no follow-up request — and no cookie round-trip — stands between the sign-in
        // and the completed invitation. Every other callback, including one whose invitation binding did not
        // survive the provider round-trip, is untouched and remains the invite middleware's to answer.
        var inviteCompletion = await InviteCallbackCompletion.TryComplete(context);
        if (inviteCompletion == InviteCallbackCompletionResult.ResponseHandled)
        {
            return;
        }

        if (inviteCompletion == InviteCallbackCompletionResult.CompletedWithRedirect) return;
        if (context.Properties is null) return;
        if (TenantAuthenticationState.TryResolvePostAuthenticationRedirectUri(
                context.HttpContext,
                context.Properties,
                context.ReturnUri,
                out var redirectUri))
        {
            context.ReturnUri = redirectUri;
        }
    }

    static bool ShouldFetchVerifiedOAuthEmail(C.OAuthProvider provider, AuthenticationProperties properties)
    {
        if (provider.CanonicalIdentity is null) return false;
        if (string.IsNullOrWhiteSpace(provider.VerifiedEmailEndpoint)) return false;
        return InvitationAuthenticationState.IsBound(properties);
    }

    static async Task AddVerifiedOAuthEmail(OAuthCreatingTicketContext context, C.OAuthProvider provider)
    {
        if (context.Principal?.Identity is not ClaimsIdentity claimsIdentity)
        {
            return;
        }

        var identity = provider.CanonicalIdentity!;
        RemoveEmailClaims(claimsIdentity, identity);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, provider.VerifiedEmailEndpoint);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("Cratis-AuthProxy", "1.0"));

            using var response = await context.Backchannel.SendAsync(request, context.HttpContext.RequestAborted);
            response.EnsureSuccessStatusCode();
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(context.HttpContext.RequestAborted));
            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                return;
            }

            var verifiedPrimaryEmails = GetVerifiedPrimaryEmails(document.RootElement);
            if (verifiedPrimaryEmails.Length != 1)
            {
                return;
            }

            claimsIdentity.AddClaim(new Claim(identity.EmailClaimType, verifiedPrimaryEmails[0]));
            claimsIdentity.AddClaim(new Claim(identity.EmailVerifiedClaimType, bool.TrueString.ToLowerInvariant()));
        }
        catch (Exception exception) when (
            (exception is HttpRequestException or JsonException or TaskCanceledException)
            && !context.HttpContext.RequestAborted.IsCancellationRequested)
        {
            return;
        }
    }

    static void RemoveEmailClaims(ClaimsIdentity claimsIdentity, C.CanonicalIdentity identity)
    {
        foreach (var claim in claimsIdentity.Claims
                     .Where(_ => string.Equals(_.Type, identity.EmailClaimType, StringComparison.Ordinal)
                         || string.Equals(_.Type, identity.EmailVerifiedClaimType, StringComparison.Ordinal))
                     .ToArray())
        {
            claimsIdentity.RemoveClaim(claim);
        }
    }

    static string[] GetVerifiedPrimaryEmails(JsonElement root) =>
        root.EnumerateArray()
            .Where(IsVerifiedPrimaryEmail)
            .Select(_ => _.GetProperty("email").GetString()!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    static bool IsVerifiedPrimaryEmail(JsonElement element) =>
        element.ValueKind == JsonValueKind.Object
        && IsTrueProperty(element, "primary")
        && IsTrueProperty(element, "verified")
        && element.TryGetProperty("email", out var email)
        && email.ValueKind == JsonValueKind.String
        && !string.IsNullOrWhiteSpace(email.GetString());

    static bool IsTrueProperty(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    static void AddProtocolAssurance(ClaimsPrincipal principal, string assuranceClaimType, string protocolAssurance)
    {
        if (principal.Claims.Any(_ => string.Equals(_.Type, assuranceClaimType, StringComparison.Ordinal)))
        {
            return;
        }

        var identity = principal.Identities.FirstOrDefault();
        identity?.AddClaim(new Claim(assuranceClaimType, protocolAssurance));
    }

    static async Task ValidateCanonicalSession(CookieValidatePrincipalContext context)
    {
        var verdict = CanonicalSessionPolicy.Evaluate(
            context.Principal!,
            context.Properties,
            context.Scheme.Name,
            context.HttpContext.RequestServices);
        if (!CanonicalSessionPolicy.Accepts(verdict))
        {
            await RejectCanonicalSession(context);
        }
    }

    static async Task RejectCanonicalSession(CookieValidatePrincipalContext context)
    {
        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(context.Scheme.Name);
    }
}
