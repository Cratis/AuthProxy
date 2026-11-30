// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.for_ForwardingPaths;

/// <summary>Checks public routing against an origin that applies its own path normalization.</summary>
/// <param name="withRules">The deployment with forwarding path rules.</param>
/// <param name="withoutRules">The deployment without forwarding path rules.</param>
public class when_resolving_public_routes(
    when_resolving_public_routes.WithRules withRules,
    when_resolving_public_routes.WithoutRules withoutRules)
    : IClassFixture<when_resolving_public_routes.WithRules>, IClassFixture<when_resolving_public_routes.WithoutRules>
{
    const string CallerAuthorization = "Bearer caller-value";

    [Theory]
    [InlineData(true, "/reports/api/health//status")]
    [InlineData(false, "/reports/api/health//status")]
    [InlineData(true, "/reports/api/health/./status")]
    [InlineData(false, "/reports/api/health/./status")]
    public async Task should_require_a_canonical_path(bool useRules, string target)
    {
        var harness = Deployment(useRules);
        harness.ClearOrigins();
        var status = await harness.Raw("GET", target, "localhost", authenticated: false, ("Authorization", CallerAuthorization));
        Assert.Equal(HttpStatusCode.NotFound, status);
        harness.AssertNoOrigins();
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task should_preserve_the_destination_and_header_policy(bool useRules, bool passAuthorization)
    {
        var harness = Deployment(useRules);
        harness.ClearOrigins();
        var target = passAuthorization ? "/REPORTS/api/Health?view=a%2Fb" : "/reports";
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

    PublicRoutes Deployment(bool useRules) => useRules ? withRules : withoutRules;

    /// <summary>The public-route deployment with forwarding rules.</summary>
    public sealed class WithRules() : PublicRoutes(true);

    /// <summary>The public-route deployment without forwarding rules.</summary>
    public sealed class WithoutRules() : PublicRoutes(false);

    /// <summary>A deployment with a plain public route and a public route that passes the caller header.</summary>
    /// <param name="useRules">Whether to configure forwarding rules.</param>
    public abstract class PublicRoutes(bool useRules) : ForwardingPathHarness(normalizeReportsPaths: true, usePathRules: useRules)
    {
        /// <inheritdoc/>
        protected override void AddSettings(IDictionary<string, string?> settings)
        {
            base.AddSettings(settings);
            const string reports = $"{C.AuthProxy.SectionKey}:Services:reports";
            settings[$"{reports}:AnonymousPaths:2"] = ReportsPrefix;
            settings[$"{reports}:PassCallerAuthorizationPaths:0"] = $"{ReportsPrefix}/api/health";
        }
    }
}
