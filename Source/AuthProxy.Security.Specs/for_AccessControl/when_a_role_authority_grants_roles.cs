// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text;
using System.Text.Json;

namespace Cratis.AuthProxy.Security.for_AccessControl;

/// <summary>
/// OWASP A01 — the roles a role authority grants reach the service in the forwarded principal beside the session's
/// own, and nowhere a caller could write or read them: not in the readable identity cookie, and not from anything the
/// caller sent.
/// </summary>
/// <param name="harness">The running proxy, its origin and its role authority.</param>
[Collection(RoleAuthoritySpecCollection.Name)]
public class when_a_role_authority_grants_roles(RoleAuthorityHarness harness) : IAsyncLifetime
{
    HttpResponseMessage? _response;
    ForwardedRequest? _forwarded;
    ForwardedRequest? _asked;

    public async ValueTask InitializeAsync()
    {
        using var client = harness.CreateSecurityClient();
        harness.VerifyEveryCaller();
        harness.Origin.Clear();
        harness.Authority.Clear();

        _response = await client.SendAsync(harness.AuthenticatedRequest(RequiredVerificationHarness.ProtectedPath).Message);
        _forwarded = harness.Origin.LastRequestTo(RequiredVerificationHarness.ProtectedPath);
        _asked = harness.Authority.LastRequestTo(WellKnownPaths.IdentityDetails);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Fact]
    public void should_forward_the_request() => Assert.NotNull(_forwarded);

    [Fact]
    public void should_ask_the_authority_about_the_caller() => Assert.False(string.IsNullOrEmpty(_asked?.Value(Headers.PrincipalId)));

    [Fact]
    public void should_name_the_tenant_to_the_authority() => Assert.Equal(RequiredVerificationHarness.TenantId, _asked?.Value(Headers.TenantId));

    [Fact]
    public void should_forward_the_granted_role() => Assert.Contains(RoleAuthorityHarness.GrantedRole, ForwardedRoles());

    [Fact]
    public void should_keep_the_session_roles() => Assert.Contains("authenticated", ForwardedRoles());

    [Fact]
    public void should_keep_the_granted_role_out_of_the_readable_cookie() =>
        Assert.DoesNotContain(RoleAuthorityHarness.GrantedRole, ReadableCookie(), StringComparison.Ordinal);

    string[] ForwardedRoles()
    {
        using var document = JsonDocument.Parse(Convert.FromBase64String(_forwarded!.Value(Headers.Principal)));
        return [.. document.RootElement.GetProperty("userRoles").EnumerateArray().Select(_ => _.GetString()!)];
    }

    string ReadableCookie()
    {
        var cookie = _response!.Headers.GetValues("Set-Cookie").Single(_ => _.StartsWith($"{Cookies.Identity}=", StringComparison.Ordinal));
        var value = Uri.UnescapeDataString(cookie.Split(';', 2)[0].Split('=', 2)[1]);
        return Encoding.UTF8.GetString(Convert.FromBase64String(value));
    }
}
