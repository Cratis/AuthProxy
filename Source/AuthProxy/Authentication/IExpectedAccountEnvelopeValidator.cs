// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Verifies the short-lived signed envelope a sign-in hand-off names its expected account in.
/// </summary>
public interface IExpectedAccountEnvelopeValidator
{
    /// <summary>
    /// Verifies an envelope and reads the account it names.
    /// </summary>
    /// <param name="envelope">The presented compact JWS.</param>
    /// <param name="cancellationToken">Cancellation of the waiting request.</param>
    /// <returns>
    /// The named account when the envelope is signed by the configured issuer, within its bounded lifetime and carries
    /// the hand-off purpose; otherwise <see langword="null"/>.
    /// </returns>
    Task<ExpectedAccount?> Validate(string envelope, CancellationToken cancellationToken);
}
