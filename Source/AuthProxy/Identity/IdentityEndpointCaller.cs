// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text.Json.Nodes;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.OnBehalfSessions;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Calls one service's <c language="text">/.cratis/me</c> endpoint and reports what it established.
/// </summary>
/// <param name="httpClientFactory">The HTTP client factory.</param>
/// <param name="logger">
/// The logger to write to. This is the resolver's own logger rather than one of this type's category, so
/// everything an operator needs to explain a single identity resolution stays on one category.
/// </param>
/// <param name="signer">The per-flow forwarded-identity signer.</param>
/// <remarks>
/// Separated from <see cref="IdentityDetailsResolver"/> because the two answer different questions. This
/// one turns an HTTP exchange into a fact — reached or not, refused or not, verdict or not — and holds no
/// opinion about what should happen next. The resolver decides what the fact is worth, which is where the
/// per-service mode belongs.
/// </remarks>
public class IdentityEndpointCaller(IHttpClientFactory httpClientFactory, ILogger logger, IForwardedIdentitySigner signer)
{
    /// <summary>
    /// Calls a service's identity endpoint and reports the outcome.
    /// </summary>
    /// <param name="call">The call to make.</param>
    /// <param name="cancellationToken">The caller's own request lifetime.</param>
    /// <returns>What the service established, and the details it supplied.</returns>
    /// <remarks>
    /// Nothing here throws. Every way the call can fail is a fact about the service, and a fact is what the
    /// resolver needs in order to apply the configured mode to it — an exception escaping would force the
    /// decision to be made in an exception handler, which is exactly how the failure direction was lost.
    /// </remarks>
    public async Task<IdentityVerificationOutcome> Call(IdentityEndpointCall call, CancellationToken cancellationToken)
    {
        var url = call.BaseUrl.TrimEnd('/') + WellKnownPaths.IdentityDetails;
        logger.CallingIdentityEndpoint(url, call.ServiceName);

        using var request = BuildRequest(url, call);

        // During an on-behalf session the principal is the represented user. The call says so exactly as a forwarded
        // request does, so the application can tell support access from the user's own sign-in here too.
        if (!TryAddOnBehalfHeaders(request, call.ServiceName, call.OnBehalf))
        {
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.OnBehalfAssertionUnavailable);
        }

        using var timeoutSource = call.Timeout > TimeSpan.Zero
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)
            : null;
        timeoutSource?.CancelAfter(call.Timeout);
        var token = timeoutSource?.Token ?? cancellationToken;

        try
        {
            return await Exchange(request, call, token);
        }
        catch (OperationCanceledException ex) when (cancellationToken.IsCancellationRequested)
        {
            logger.ErrorCallingIdentityEndpoint(ex, call.ServiceName, LogLevel.Debug);
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.Canceled);
        }
        catch (OperationCanceledException ex)
        {
            logger.ErrorCallingIdentityEndpoint(ex, call.ServiceName, FailureLevel(call));
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.TimedOut);
        }
        catch (Exception ex)
        {
            logger.ErrorCallingIdentityEndpoint(ex, call.ServiceName, FailureLevel(call));
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.TransportFailure);
        }
    }

    static HttpRequestMessage BuildRequest(string url, IdentityEndpointCall call)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.SetMicrosoftIdentityHeaders(call.Principal);
        var tenant = HeaderValue.ToTransportValue(call.TenantId);
        request.Headers.Add(Headers.TenantId, tenant);
        request.Headers.Add(Headers.LegacyTenantId, tenant);
        return request;
    }

    static LogLevel FailureLevel(IdentityEndpointCall call) => call.DenialWillBeLogged ? LogLevel.Debug : LogLevel.Error;

    /// <summary>
    /// Reads one boolean verdict property, ignoring the casing a service happens to serialize with.
    /// </summary>
    /// <param name="root">The parsed response object, which exposes every occurrence of a property.</param>
    /// <param name="name">The property name to read.</param>
    /// <returns>The verdict, or <see langword="null"/> when the body states none.</returns>
    /// <exception cref="InvalidOperationException">The verdict property appears more than once.</exception>
    /// <remarks>
    /// Only a JSON boolean counts. A string, a number or a missing property all mean the service stated no
    /// verdict — inferring one from a quoted affirmative would be guessing at an authorization decision.
    /// </remarks>
    static bool? ReadVerdict(JsonElement root, string name) =>
        root.EnumerateObject().SingleOrDefault(property => string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase)).Value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };

    static IdentityVerificationOutcome CreateOutcome(JsonObject parsed, (bool? Authorized, bool? Authenticated) verdicts)
    {
        // Preserved exactly as released: a service may answer the full identity envelope, or the bare
        // details object. Anything that is not an envelope is details, and details alone say nothing about
        // whether the caller may be here.
        var details = parsed["details"]?.AsObject() ?? parsed;

        return verdicts switch
        {
            (false, _) => IdentityVerificationOutcome.Denied(IdentityVerificationReason.NotAuthorized, details),
            (true, false) => IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.ConflictingVerdict, details),
            (true, _) => IdentityVerificationOutcome.Positive(details),
            _ => IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.NoVerdict, details)
        };
    }

    async Task<IdentityVerificationOutcome> Exchange(HttpRequestMessage request, IdentityEndpointCall call, CancellationToken token)
    {
        var signing = signer.Sign(request, new(ForwardedIdentityFlow.IdentityDetails, call.ServiceName));
        if (signing == ForwardedIdentitySigningOutcome.Refused)
        {
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.ForwardedIdentityNotSigned);
        }

        using var client = signing == ForwardedIdentitySigningOutcome.SignatureCreated ? httpClientFactory.CreateClient(ForwardedIdentityServiceCollectionExtensions.HttpClientName) : httpClientFactory.CreateClient();
        using var httpResponse = await client.SendAsync(request, token);

        if (httpResponse.StatusCode == HttpStatusCode.Forbidden)
        {
            logger.IdentityEndpointForbidden(call.ServiceName, call.LogIdentifier);
            return IdentityVerificationOutcome.Denied(IdentityVerificationReason.Forbidden);
        }

        if (!httpResponse.IsSuccessStatusCode)
        {
            logger.IdentityEndpointUnsuccessful(call.ServiceName, (int)httpResponse.StatusCode, call.DenialWillBeLogged ? LogLevel.Debug : LogLevel.Warning);
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.UnsuccessfulStatusCode);
        }

        return await ReadSuccessfulResponse(httpResponse.Content, call.ServiceName, call.DenialWillBeLogged, token);
    }

    bool TryAddOnBehalfHeaders(HttpRequestMessage request, string serviceName, OnBehalfContext? onBehalf)
    {
        if (onBehalf is null)
        {
            return true;
        }

        var forward = new OnBehalfForward(serviceName, HttpMethod.Get, request.RequestUri!.AbsolutePath);
        if (!onBehalf.TryIssueAssertion(forward, request.Headers.GetValues(Headers.Principal).Single(), out var assertion))
        {
            logger.OnBehalfAssertionUnavailable(serviceName);
            return false;
        }

        request.Headers.Add(Headers.OnBehalfActor, onBehalf.ActorHeader);
        request.Headers.Add(Headers.OnBehalfAssertion, assertion);
        return true;
    }

    async Task<IdentityVerificationOutcome> ReadSuccessfulResponse(HttpContent content, string serviceName, bool denialWillBeLogged, CancellationToken token)
    {
        var body = await content.ReadAsStringAsync(token);
        return string.IsNullOrWhiteSpace(body)
            ? IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.EmptyResponse)
            : ReadOutcome(body, serviceName, denialWillBeLogged);
    }

    /// <summary>
    /// Reads a successful response body into an outcome.
    /// </summary>
    /// <param name="body">The response body.</param>
    /// <param name="serviceName">The configured name of the service being called.</param>
    /// <param name="denialWillBeLogged">Whether the resolver will log failures as Required denials.</param>
    /// <returns>What the body established, and the details it carried.</returns>
    IdentityVerificationOutcome ReadOutcome(string body, string serviceName, bool denialWillBeLogged)
    {
        JsonObject parsed;
        (bool? Authorized, bool? Authenticated) verdicts;
        try
        {
            var root = JsonElement.Parse(body);
            parsed = JsonObject.Create(root) ?? new JsonObject();
            verdicts = root.ValueKind == JsonValueKind.Null
                ? default
                : (ReadVerdict(root, "isAuthorized"), ReadVerdict(root, "isAuthenticated"));
        }
        catch (Exception ex)
        {
            logger.CouldNotParseIdentityResponse(ex, serviceName, denialWillBeLogged ? LogLevel.Debug : LogLevel.Warning);
            return IdentityVerificationOutcome.Indeterminate(IdentityVerificationReason.UnreadableResponse);
        }

        return CreateOutcome(parsed, verdicts);
    }
}
