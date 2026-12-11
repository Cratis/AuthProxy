// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The sealed content of a rehearsal cookie: the value and the account it was written for.
/// </summary>
/// <param name="Value">The rehearsal name or the overrides text.</param>
/// <param name="Kind">The account binding kind.</param>
/// <param name="ProviderKey">The account's provider key.</param>
/// <param name="Issuer">The account's issuer.</param>
/// <param name="Subject">The account's subject.</param>
public sealed record RehearsalCookiePayload(string Value, string Kind, string ProviderKey, string Issuer, string Subject);
