// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.AccessTokens.for_UserTokenSessions.given;

/// <summary>
/// An OAuth 2.0 (GitHub-shaped) sign-in whose token response and user profile have just arrived.
/// </summary>
public class an_oauth_sign_in_creating_its_ticket : Specification
{
    protected C.OAuthProvider _provider;
    protected AuthenticationProperties _properties;
    protected HttpContext _http;
    protected OAuthCreatingTicketContext _context;

    protected UserTokenSession? Pending => _http.Items.Values.OfType<UserTokenSession>().SingleOrDefault();

    void Establish()
    {
        _provider = new C.OAuthProvider
        {
            Name = "GitHub",
            KeepTokens = true,
            CanonicalIdentity = new C.CanonicalIdentity { ProviderKey = "github", Issuer = "https://github.com", SubjectClaimType = "sub" }
        };
        var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        _http = new DefaultHttpContext { RequestServices = services };
        _properties = new AuthenticationProperties();

        var identity = new ClaimsIdentity("test");
        identity.AddClaim(new Claim("sub", "42"));
        var tokens = OAuthTokenResponse.Success(JsonDocument.Parse("""{"access_token":"user-token","token_type":"bearer","refresh_token":"refresh-token","expires_in":"28800"}"""));
        _context = new OAuthCreatingTicketContext(
            new ClaimsPrincipal(identity),
            _properties,
            _http,
            new AuthenticationScheme("github", null, typeof(OAuthHandler<OAuthOptions>)),
            new OAuthOptions(),
            new HttpClient(),
            tokens,
            JsonElement.Parse("{}"));
    }
}
