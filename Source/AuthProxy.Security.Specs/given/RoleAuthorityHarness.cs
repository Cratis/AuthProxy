// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;

namespace Cratis.AuthProxy.Security.given;

/// <summary>
/// The required-verification deployment with a role authority added to its service: a second real origin that answers
/// the roles AuthProxy adds to the caller of that service.
/// </summary>
/// <remarks>
/// End to end on purpose. A unit spec establishes that the resolver adds the roles; only a running proxy establishes
/// that they reach the backend inside the forwarded principal, that the authority was asked over a socket with the
/// identity headers, and that the readable cookie the browser keeps never carries them.
/// </remarks>
public class RoleAuthorityHarness : RequiredVerificationHarness
{
    /// <summary>The role the authority grants.</summary>
    public const string GrantedRole = "Maintainer";

    /// <summary>
    /// Initializes a new instance of the <see cref="RoleAuthorityHarness"/> class.
    /// </summary>
    public RoleAuthorityHarness()
    {
        Authority = RecordingBackend.Start().GetAwaiter().GetResult();
        Authority.IdentityResponse = () => Results.Json(new
        {
            isAuthenticated = true,
            isAuthorized = true,
            roles = new[] { GrantedRole },
            details = new { }
        });
    }

    /// <summary>
    /// Gets the role authority, and the record of what it was asked.
    /// </summary>
    public RecordingBackend Authority { get; }

    /// <inheritdoc/>
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            [$"{C.AuthProxy.SectionKey}:Services:app:RoleAuthorities:0:Name"] = "identity",
            [$"{C.AuthProxy.SectionKey}:Services:app:RoleAuthorities:0:Url"] = $"{Authority.BaseUrl.TrimEnd('/')}{WellKnownPaths.IdentityDetails}",
            [$"{C.AuthProxy.SectionKey}:Services:app:RoleAuthorities:0:IdentityVerification"] = nameof(C.IdentityVerificationMode.Required),
        }));
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            Authority.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}
