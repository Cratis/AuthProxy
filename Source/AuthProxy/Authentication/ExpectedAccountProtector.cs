// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Protects the expected account of a refused hand-off with the application's ASP.NET Core Data Protection key ring.
/// </summary>
/// <param name="dataProtectionProvider">The data-protection provider.</param>
/// <param name="timeProvider">The clock the expiry is read against.</param>
public sealed class ExpectedAccountProtector(IDataProtectionProvider dataProtectionProvider, TimeProvider timeProvider) : IExpectedAccountProtector
{
    /// <summary>
    /// The data-protection purpose the expected account is sealed under.
    /// </summary>
    /// <remarks>
    /// Its own purpose, distinct from every other cookie sharing the key ring, so a value sealed for one flow can
    /// never be unsealed as another. A spec pins that the purposes differ.
    /// </remarks>
    public const string Purpose = "Cratis.AuthProxy.ExpectedAccount.v1";

    readonly IDataProtector _protector = dataProtectionProvider.CreateProtector(Purpose);

    /// <inheritdoc />
    public string Protect(ExpectedAccountState state) => _protector.Protect(JsonSerializer.Serialize(state));

    /// <inheritdoc />
    public bool TryUnprotect(string protectedState, out ExpectedAccountState state)
    {
        state = default!;
        try
        {
            var deserialized = JsonSerializer.Deserialize<ExpectedAccountState>(_protector.Unprotect(protectedState));
            if (deserialized is null || deserialized.ExpiresAt <= timeProvider.GetUtcNow())
            {
                return false;
            }

            state = deserialized;
            return true;
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException)
        {
            return false;
        }
    }
}
