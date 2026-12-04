// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Represents the verified expected account a refused hand-off re-arms its retry with.
/// </summary>
/// <param name="ProviderKey">The provider key the hand-off named.</param>
/// <param name="Subject">The provider subject the hand-off named.</param>
/// <param name="Hint">The address or login the provider may be steered to, or empty.</param>
/// <param name="ReturnUrl">The relative destination the original hand-off was heading to.</param>
/// <param name="ExpiresAt">The time at which the protected browser state expires.</param>
/// <remarks>
/// It exists so <em>Use another account</em> cannot complete silently as a third wrong account: the retry carries the
/// same check, and the account it names never travels in a URL.
/// </remarks>
public sealed record ExpectedAccountState(
    string ProviderKey,
    string Subject,
    string Hint,
    string ReturnUrl,
    DateTimeOffset ExpiresAt);
