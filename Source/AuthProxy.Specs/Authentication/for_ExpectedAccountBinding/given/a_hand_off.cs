// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountBinding.given;

/// <summary>
/// Builds the requests a hand-off arrives on: one presenting a signed envelope, one carrying the re-armed account of a
/// refused attempt.
/// </summary>
public static class a_hand_off
{
    /// <summary>The provider scheme the hand-off targets.</summary>
    public const string Scheme = "google";

    /// <summary>
    /// Builds one provider configured with a canonical identity.
    /// </summary>
    /// <param name="providerKey">The canonical provider key, or empty for a provider without canonical identity.</param>
    /// <returns>The authentication configuration.</returns>
    public static C.Authentication Providers(string providerKey) => new()
    {
        OidcProviders =
        [
            new C.OidcProvider
            {
                Name = "Google",
                Authority = "https://accounts.google.com",
                ClientId = "client",
                ClientSecret = "secret",
                CanonicalIdentity = providerKey.Length == 0
                    ? null
                    : new C.CanonicalIdentity { ProviderKey = providerKey, SubjectClaimType = "sub" }
            }
        ]
    };

    /// <summary>
    /// Builds a request presenting an envelope a validator verifies into the given account.
    /// </summary>
    /// <param name="envelope">The presented envelope.</param>
    /// <param name="verified">What the validator makes of it, or null when it cannot be verified.</param>
    /// <returns>The request.</returns>
    public static DefaultHttpContext Presenting(string envelope, ExpectedAccount? verified)
    {
        var validator = Substitute.For<IExpectedAccountEnvelopeValidator>();
        validator.Validate(envelope, Arg.Any<CancellationToken>()).Returns(Task.FromResult(verified));
        var context = Context(services => services.AddSingleton(validator));
        context.Request.QueryString = QueryString.Create(ExpectedAccountBinding.QueryKey, envelope);
        return context;
    }

    /// <summary>
    /// Builds a request carrying the protected expected account a refused hand-off re-armed.
    /// </summary>
    /// <param name="state">The re-armed state, or null when the cookie cannot be unprotected.</param>
    /// <returns>The request.</returns>
    public static DefaultHttpContext ReArmedWith(ExpectedAccountState? state)
    {
        const string cookie = "protected-state";
        var protector = Substitute.For<IExpectedAccountProtector>();
        protector.TryUnprotect(cookie, out Arg.Any<ExpectedAccountState>())
            .Returns(call =>
            {
                call[1] = state;
                return state is not null;
            });
        var context = Context(services => services.AddSingleton(protector));
        context.Request.Headers.Cookie = $"{Cookies.ExpectedAccount}={cookie}";
        return context;
    }

    static DefaultHttpContext Context(Action<IServiceCollection> register)
    {
        var services = new ServiceCollection();
        register(services);
        return new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
    }
}
