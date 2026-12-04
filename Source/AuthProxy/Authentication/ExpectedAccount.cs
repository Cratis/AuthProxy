// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Represents the provider account a verified hand-off envelope named.
/// </summary>
/// <param name="ProviderKey">The configured provider key the hand-off names, as in <see cref="CanonicalFederatedIdentity.ProviderKey"/>.</param>
/// <param name="Subject">The provider subject the hand-off names, as in <see cref="CanonicalFederatedIdentity.Subject"/>.</param>
/// <param name="Hint">The address or login the provider may be steered to, or empty when the envelope disclosed none.</param>
/// <remarks>
/// Every value here came out of a signature AuthProxy verified. It constrains which account may complete a sign-in and
/// grants nothing: it establishes no session, no tenant and no authorization.
/// </remarks>
public sealed record ExpectedAccount(string ProviderKey, string Subject, string Hint);
