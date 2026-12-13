// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace Cratis.AuthProxy.Identity.for_IdentityAuthorizationCache.when_reusing_a_version_2_record.given;

/// <summary>
/// A record sealed by the release before role authorities: version 2, carrying no roles digest.
/// </summary>
public class a_version_2_record : Specification
{
    protected const string TenantId = "tenant-a";

    protected IdentityAuthorizationCache _cache;
    protected ClientPrincipal _principal;
    protected DefaultHttpContext _context;

    void Establish()
    {
        var configuration = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        var config = new C.AuthProxy { Session = new C.Session { IdentityRevalidationInterval = TimeSpan.FromMinutes(10) } };
        configuration.CurrentValue.Returns(config);
        var provider = new EphemeralDataProtectionProvider();
        _cache = new IdentityAuthorizationCache(provider, configuration, Substitute.For<ILogger<IdentityAuthorizationCache>>());

        _principal = new ClientPrincipal { IdentityProvider = "legacy-provider", UserId = "user-1" };
        IdentityAccountBinding.TryCreate(_principal, config.Authentication.TotalProviderCount, out var account).ShouldBeTrue();
        var payload = JsonSerializer.Serialize(new IdentityAuthorizationRecord
        {
            Version = IdentityAuthorizationRecord.PreviousVersion,
            RequiredVerificationServices = [],
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
            TenantId = TenantId,
            Account = account
        });

        _context = new DefaultHttpContext();
        _context.Request.Headers.Cookie = $"{Cookies.IdentityAuthorization}={provider.CreateProtector("Cratis.AuthProxy.Identity.Authorization.v2").Protect(payload)}";
    }
}
