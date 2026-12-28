// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Cratis.AuthProxy.Security.for_ForwardingPaths;

/// <summary>Checks public routing against an origin that applies its own path normalization.</summary>
/// <param name="withRules">The deployment with forwarding path rules.</param>
/// <param name="withoutRules">The deployment without forwarding path rules.</param>
/// <param name="defaultCompatibility">The deployment without canonical-path enforcement.</param>
public class when_resolving_public_routes(
    when_resolving_public_routes.WithRules withRules,
    when_resolving_public_routes.WithoutRules withoutRules,
    when_resolving_public_routes.DefaultCompatibility defaultCompatibility)
    : IClassFixture<when_resolving_public_routes.WithRules>,
      IClassFixture<when_resolving_public_routes.WithoutRules>,
      IClassFixture<when_resolving_public_routes.DefaultCompatibility>
{
    const string CallerAuthorization = "Bearer caller-value";
    const string RawTargetModeHeader = "X-Test-Raw-Target-Mode";

    [Theory]
    [InlineData(true, "/reports/api/health//status")]
    [InlineData(false, "/reports/api/health//status")]
    [InlineData(true, "/reports/api/health/./status")]
    [InlineData(false, "/reports/api/health/./status")]
    [InlineData(true, "/reports/api/health%2Fstatus")]
    [InlineData(false, "/reports/api/health%2Fstatus")]
    [InlineData(true, "/reports/api/health/../health")]
    [InlineData(false, "/reports/api/health/../health")]
    [InlineData(true, "/reports/api/health/..;/health")]
    [InlineData(false, "/reports/api/health/..;/health")]
    [InlineData(true, "/reports/api/health\\status")]
    [InlineData(false, "/reports/api/health\\status")]
    [InlineData(true, "/reports/api/h%65alth")]
    [InlineData(false, "/reports/api/h%65alth")]
    [InlineData(true, "/reports/api/health.")]
    [InlineData(false, "/reports/api/health.")]
    [InlineData(true, "/reports/api/health/status.")]
    [InlineData(false, "/reports/api/health/status.")]
    [InlineData(true, "http://localhost/reports/api/h%65alth")]
    [InlineData(false, "http://localhost/reports/api/h%65alth")]
    public async Task should_require_a_canonical_path(bool useRules, string target)
    {
        var harness = Deployment(useRules);
        harness.ClearOrigins();
        var status = await harness.Raw("GET", target, "localhost", authenticated: false, ("Authorization", CallerAuthorization));
        Assert.Equal(HttpStatusCode.NotFound, status);
        harness.AssertNoOrigins();
    }

    [Theory]
    [InlineData(true, true, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    [InlineData(true, true, true)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    [InlineData(false, false, true)]
    public async Task should_preserve_the_destination_and_header_policy(bool useRules, bool passAuthorization, bool absoluteForm)
    {
        var harness = Deployment(useRules);
        harness.ClearOrigins();
        var pathAndQuery = passAuthorization ? "/REPORTS/api/Health?view=a%2Fb" : "/reports";
        var target = absoluteForm ? $"http://localhost{pathAndQuery}" : pathAndQuery;
        var status = await harness.Raw("GET", target, "localhost", authenticated: false, ("Authorization", CallerAuthorization));

        Assert.Equal(HttpStatusCode.OK, status);
        var origin = passAuthorization ? harness.Reports : harness.ReportsFrontend;
        harness.AssertOnlyOrigin(origin, passAuthorization ? "/api/Health" : "/");
        var received = Assert.Single(origin.Received);
        Assert.Equal(passAuthorization ? "?view=a%2Fb" : string.Empty, received.QueryString);
        Assert.Equal(passAuthorization, received.Has("Authorization"));
        if (passAuthorization)
        {
            Assert.Equal(CallerAuthorization, received.Value("Authorization"));
        }
    }

    [Theory]
    [InlineData(true, "/reports/")]
    [InlineData(false, "/reports/")]
    [InlineData(true, "/reports/api/health/deeper/path")]
    [InlineData(false, "/reports/api/health/deeper/path")]
    public async Task should_serve_canonical_paths_under_the_service_prefix(bool useRules, string target)
    {
        var harness = Deployment(useRules);
        harness.ClearOrigins();
        var status = await harness.Raw("GET", target, "localhost", authenticated: false);
        Assert.Equal(HttpStatusCode.OK, status);
    }

    [Theory]
    [InlineData(true, "/open/page", HttpStatusCode.OK)]
    [InlineData(false, "/open/page", HttpStatusCode.OK)]
    [InlineData(true, "/open//page", HttpStatusCode.NotFound)]
    [InlineData(false, "/open//page", HttpStatusCode.NotFound)]
    public async Task should_apply_the_same_check_without_a_stripped_prefix(bool useRules, string target, HttpStatusCode expected)
    {
        var harness = Deployment(useRules);
        harness.ClearOrigins();
        var status = await harness.Raw("GET", target, "portal.example.test", authenticated: false);
        Assert.Equal(expected, status);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("empty")]
    public async Task should_deny_a_request_without_an_original_target(string mode)
    {
        withoutRules.ClearOrigins();
        var status = await withoutRules.Raw(
            "GET",
            "/reports/api/health",
            "localhost",
            authenticated: false,
            (RawTargetModeHeader, mode),
            ("Authorization", CallerAuthorization));

        Assert.Equal(HttpStatusCode.NotFound, status);
        withoutRules.AssertNoOrigins();
    }

    [Fact]
    public async Task should_allow_a_noncanonical_path_and_warn_once_for_the_route_when_the_check_is_off()
    {
        const string warning = nameof(IngressExtensionsLogging.NonCanonicalAnonymousPathAllowed);
        defaultCompatibility.ClearOrigins();
        var previousWarnings = defaultCompatibility.Logs.CountWarnings(warning);

        foreach (var target in new[] { "/reports/api/h%65alth", "/reports/api/health/./status" })
        {
            var status = await defaultCompatibility.Raw("GET", target, "localhost", authenticated: false, ("Authorization", CallerAuthorization));
            Assert.Equal(HttpStatusCode.OK, status);
        }

        Assert.Collection(
            defaultCompatibility.Reports.Received,
            first => Assert.Equal("/api/health", first.Path),
            second => Assert.Equal("/api/health/status", second.Path));
        Assert.All(defaultCompatibility.Reports.Received, request => Assert.Equal(CallerAuthorization, request.Value("Authorization")));
        Assert.Equal(previousWarnings + 1, defaultCompatibility.Logs.CountWarnings(warning));
    }

    [Fact]
    public async Task should_allow_a_missing_original_target_without_forwarding_the_caller_header_when_the_check_is_off()
    {
        defaultCompatibility.ClearOrigins();
        var status = await defaultCompatibility.Raw(
            "GET",
            "/reports/api/identity",
            "localhost",
            authenticated: false,
            (RawTargetModeHeader, "empty"),
            ("Authorization", CallerAuthorization));

        Assert.Equal(HttpStatusCode.OK, status);
        defaultCompatibility.AssertOnlyOrigin(defaultCompatibility.Reports, "/api/identity");
        Assert.False(Assert.Single(defaultCompatibility.Reports.Received).Has("Authorization"));
    }

    [Fact]
    public async Task should_warn_at_startup_and_keep_serving_a_dotted_anonymous_declaration_when_the_check_is_off()
    {
        defaultCompatibility.ClearOrigins();
        var status = await defaultCompatibility.Raw("GET", "/reports/api/release.", "localhost", authenticated: false);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(1, defaultCompatibility.Logs.CountWarnings(nameof(ReverseProxy.MicroserviceReverseProxyConfigProviderLogging.NonCanonicalAnonymousPathDeclared)));
    }

    PublicRoutes Deployment(bool useRules) => useRules ? withRules : withoutRules;

    /// <summary>The public-route deployment with forwarding rules.</summary>
    public sealed class WithRules() : PublicRoutes(useRules: true, requireCanonicalPath: true);

    /// <summary>The public-route deployment without forwarding rules.</summary>
    public sealed class WithoutRules() : PublicRoutes(useRules: false, requireCanonicalPath: true);

    /// <summary>The public-route deployment with canonical-path enforcement switched off.</summary>
    public sealed class DefaultCompatibility() : PublicRoutes(useRules: false, requireCanonicalPath: false);

    /// <summary>A deployment with a plain public route and a public route that passes the caller header.</summary>
    /// <param name="useRules">Whether to configure forwarding rules.</param>
    /// <param name="requireCanonicalPath">Whether to leave canonical-path enforcement at its default, which is on; otherwise it is switched off.</param>
    public abstract class PublicRoutes(bool useRules, bool requireCanonicalPath) : ForwardingPathHarness(normalizeReportsPaths: true, usePathRules: useRules)
    {
        /// <summary>Gets the recorded operator warnings.</summary>
        public CapturedLogs Logs { get; } = new();

        /// <inheritdoc/>
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.ConfigureLogging(logging => logging.AddProvider(Logs));
            builder.ConfigureTestServices(services => services.AddSingleton<IStartupFilter, OriginalTargetStartupFilter>());
        }

        /// <inheritdoc/>
        protected override void AddSettings(IDictionary<string, string?> settings)
        {
            base.AddSettings(settings);
            const string reports = $"{C.AuthProxy.SectionKey}:Services:reports";
            if (!requireCanonicalPath)
            {
                settings[$"{C.AuthProxy.SectionKey}:RequireCanonicalAnonymousPaths"] = "false";
            }

            settings[$"{reports}:AnonymousPaths:2"] = ReportsPrefix;
            settings[$"{reports}:AnonymousPaths:3"] = $"{ReportsPrefix}/api/release.";
            settings[$"{reports}:AnonymousPaths:4"] = $"{ReportsPrefix}/api/identity";
            settings[$"{C.AuthProxy.SectionKey}:Services:portal:AnonymousPaths:0"] = "/open";
            settings[$"{reports}:PassCallerAuthorizationPaths:0"] = $"{ReportsPrefix}/api/health";
            settings[$"{reports}:PassCallerAuthorizationPaths:1"] = $"{ReportsPrefix}/api/identity";
        }
    }

    sealed class OriginalTargetStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, continuation) =>
            {
                if (context.Request.Headers.TryGetValue(RawTargetModeHeader, out var mode))
                {
                    context.Request.Headers.Remove(RawTargetModeHeader);
                    context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget = mode == "null" ? null! : string.Empty;
                }

                return continuation(context);
            });
            next(app);
        };
    }
}
