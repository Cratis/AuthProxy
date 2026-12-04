// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_SelectProviderMiddleware;

/// <summary>
/// After a refused hand-off the person may simply navigate back to the site instead of following the page's own
/// action. With one provider configured that navigation is challenged directly, so it has to carry the re-armed
/// expected account too — without it, going to the site after a refusal signs the wrong account in after all.
/// </summary>
public class when_a_refused_hand_off_re_armed_its_check : Specification
{
    const string ProviderKey = "my-provider-key";
    const string Subject = "account-a-subject";
    const string ProtectedCookie = "protected-state";

    SelectProviderMiddleware _middleware;
    DefaultHttpContext _context;
    AuthenticationProperties? _challengeProperties;

    void Establish()
    {
        var proxyConfig = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        proxyConfig.CurrentValue.Returns(new C.AuthProxy());

        var authConfig = Substitute.For<IOptionsMonitor<C.Authentication>>();
        authConfig.CurrentValue.Returns(new C.Authentication
        {
            OidcProviders =
            [
                new C.OidcProvider
                {
                    Name = "my-provider",
                    Authority = "https://auth.example.com",
                    ClientId = "id",
                    CanonicalIdentity = new C.CanonicalIdentity { ProviderKey = ProviderKey, SubjectClaimType = "sub" }
                }
            ]
        });

        _middleware = new SelectProviderMiddleware(
            _ => Task.CompletedTask,
            proxyConfig,
            authConfig,
            Substitute.For<IErrorPageProvider>(),
            Substitute.For<ITenantResolver>(),
            Substitute.For<IAuthenticationSchemeProvider>());

        _context = new DefaultHttpContext();
        _context.Request.Path = "/protected";
        _context.Request.Headers["Sec-Fetch-Dest"] = "document";
        _context.Request.Headers.Cookie = $"{Cookies.ExpectedAccount}={ProtectedCookie}";
        _context.Response.Body = new MemoryStream();

        var authService = Substitute.For<IAuthenticationService>();
        authService
            .ChallengeAsync(Arg.Any<HttpContext>(), Arg.Any<string>(), Arg.Do<AuthenticationProperties>(_ => _challengeProperties = _))
            .Returns(Task.CompletedTask);

        var state = new ExpectedAccountState(ProviderKey, Subject, "account.a@example.com", DateTimeOffset.UtcNow.AddMinutes(5));
        var protector = Substitute.For<IExpectedAccountProtector>();
        protector.TryUnprotect(ProtectedCookie, out Arg.Any<ExpectedAccountState>())
            .Returns(call =>
            {
                call[1] = state;
                return true;
            });

        var services = new ServiceCollection();
        services.AddSingleton(authService);
        services.AddSingleton(protector);
        _context.RequestServices = services.BuildServiceProvider();
    }

    async Task Because() => await _middleware.InvokeAsync(_context);

    [Fact] void should_still_challenge_the_provider() => _challengeProperties.ShouldNotBeNull();

    [Fact]
    void should_carry_the_re_armed_subject() =>
        _challengeProperties!.Items[ExpectedAccountBinding.SubjectStateKey].ShouldEqual(Subject);

    [Fact]
    void should_carry_the_re_armed_provider() =>
        _challengeProperties!.Items[ExpectedAccountBinding.ProviderStateKey].ShouldEqual(ProviderKey);

    [Fact]
    void should_steer_the_provider_at_the_expected_account() =>
        _challengeProperties!.Items[LoginHintChallenge.PropertyKey].ShouldEqual("account.a@example.com");
}
