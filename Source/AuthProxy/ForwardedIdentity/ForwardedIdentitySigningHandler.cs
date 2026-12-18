// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ForwardedIdentity;

/// <summary>Signs each final outbound YARP message immediately before transport.</summary>
/// <param name="signer">The per-flow v1 signer.</param>
/// <param name="logger">The redacted signing logger.</param>
internal sealed class ForwardedIdentitySigningHandler(IForwardedIdentitySigner signer, ILogger logger) : DelegatingHandler
{
    /// <inheritdoc/>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // Before anything is signed, so the proof covers the tenant that is actually sent, and for every route, signed or not.
        try
        {
            if (TenantHeaders.Sanitize(request.Headers))
            {
                logger.TenantHeaderRepeated();
            }
        }
        catch (TenantHeaderIsAmbiguous)
        {
            logger.TenantHeaderRefused();
            throw;
        }

        request.Options.TryGetValue(ForwardedIdentitySigningSnapshot.OptionsKey, out var snapshot);
        var outcome = PrepareForwardedIdentity(request);
        if (outcome == ForwardedIdentitySigningOutcome.Refused || !HasRequiredRehearsalProof(request, snapshot, outcome))
        {
            logger.SigningRefused();
            throw new ForwardedIdentityCouldNotBeSigned();
        }
        return base.SendAsync(request, cancellationToken);
    }

    static bool HasRequiredRehearsalProof(HttpRequestMessage request, ForwardedIdentitySigningSnapshot? snapshot, ForwardedIdentitySigningOutcome outcome)
    {
        if (snapshot?.Rehearsal is not { } rehearsal)
        {
            return true;
        }

        return outcome == ForwardedIdentitySigningOutcome.SignatureCreated
            && SingleHeader(request, Headers.Rehearsal) == rehearsal
            && SingleHeader(request, Headers.ForwardedIdentitySignature) is { } proof
            && snapshot.Settings is { } settings && string.Equals(settings.Version, "v1", StringComparison.Ordinal)
            && ForwardedIdentitySigningKey.TryCreate(settings, out var key, out _)
            && ForwardedIdentityEnvelope.CoversRehearsal(request, key!, proof);
    }

    static string? SingleHeader(HttpRequestMessage request, string name) =>
        request.Headers.NonValidated.TryGetValues(name, out var values) && values.Count == 1 ? values.First() : null;

    ForwardedIdentitySigningOutcome PrepareForwardedIdentity(HttpRequestMessage request)
    {
        if (request.Options.TryGetValue(AnonymousPaths.ForwardWithoutIdentity, out var anonymous) && anonymous)
        {
            // Last outbound boundary: remove caller-supplied and proxy-generated identity alike.
            SpoofableHeaders.Strip(request.Headers);

            // Only an operator-listed route forwards the caller's own header; nothing else identity-related survives.
            if (!request.Options.TryGetValue(AnonymousPaths.PassCallerAuthorization, out var pass) || !pass)
            {
                request.Headers.Remove("Authorization");
            }
            return ForwardedIdentitySigningOutcome.NotConfigured;
        }

        if (request.Options.TryGetValue(ForwardedIdentitySigningTarget.OptionsKey, out var target))
        {
            return signer.Sign(request, target);
        }

        request.Headers.Remove(Headers.ForwardedIdentitySignature);
        return ForwardedIdentitySigningOutcome.NotConfigured;
    }
}
