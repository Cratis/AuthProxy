// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Cratis.AuthProxy.for_LinkMiddleware.given;

namespace Cratis.AuthProxy.for_LinkMiddleware;

/// <summary>
/// Exercises fresh challenges against an application that expires and consumes its link tokens.
/// </summary>
/// <param name="host">The shared round-trip host with separate tokens for each scenario.</param>
public class when_a_link_token_expires_or_is_reused(LinkTokenRoundTrips host) : Specification, IClassFixture<LinkTokenRoundTrips>
{
    static readonly CallbackOutcome _genericFailure = new(HttpStatusCode.Forbidden, null, "text/html");

    /// <summary>
    /// Verifies that the callback returns the generic link failure for an expired token.
    /// </summary>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    [Fact]
    public async Task should_refuse_an_expired_token()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = host.IssueToken(DateTimeOffset.UnixEpoch);
        using var browser = host.CreateBrowser();
        var callback = await BeginLink(browser, token, cancellationToken);

        var result = await CompleteLink(browser, callback, cancellationToken);

        result.ShouldEqual(_genericFailure);
    }

    /// <summary>
    /// Verifies that only one fresh flow can redeem a token, even with concurrent callbacks.
    /// </summary>
    /// <param name="concurrent">Whether to send the callbacks together or complete one flow before starting the next.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task should_refuse_a_second_redemption_in_a_fresh_flow(bool concurrent)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = host.IssueToken(concurrent: concurrent);
        using var firstBrowser = host.CreateBrowser();
        using var secondBrowser = host.CreateBrowser();

        var firstCallback = await BeginLink(firstBrowser, token, cancellationToken);
        if (concurrent)
        {
            var secondCallback = await BeginLink(secondBrowser, token, cancellationToken);
            var results = await Task.WhenAll(
                CompleteLink(firstBrowser, firstCallback, cancellationToken),
                CompleteLink(secondBrowser, secondCallback, cancellationToken));

            results.Count(IsLinkComplete).ShouldEqual(1);
            results.Count(result => result == _genericFailure).ShouldEqual(1);
        }
        else
        {
            var first = await CompleteLink(firstBrowser, firstCallback, cancellationToken);
            var secondCallback = await BeginLink(secondBrowser, token, cancellationToken);
            var second = await CompleteLink(secondBrowser, secondCallback, cancellationToken);

            IsLinkComplete(first).ShouldBeTrue();
            second.ShouldEqual(_genericFailure);
        }
    }

    static async Task<string> BeginLink(HttpClient browser, string token, CancellationToken cancellationToken)
    {
        using var signIn = await browser.PostAsync(LinkRoundTripHost.SignInPath, content: null, cancellationToken);
        signIn.EnsureSuccessStatusCode();
        return await LinkRoundTripHost.BeginLinkCallback(browser, token, cancellationToken);
    }

    static async Task<CallbackOutcome> CompleteLink(HttpClient browser, string callback, CancellationToken cancellationToken)
    {
        using var response = await browser.GetAsync(callback, cancellationToken);
        return new(response.StatusCode, response.Headers.Location?.OriginalString, response.Content.Headers.ContentType?.MediaType);
    }

    static bool IsLinkComplete(CallbackOutcome outcome) =>
        outcome.Status == HttpStatusCode.Redirect && outcome.Location == WellKnownPaths.LinkComplete;

    readonly record struct CallbackOutcome(HttpStatusCode Status, string? Location, string? ContentType);
}
