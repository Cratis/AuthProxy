// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Cratis.AuthProxy.Identity;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Reads and writes the sealed <see cref="Cookies.Rehearsal"/> and <see cref="Cookies.AvailabilityOverrides"/> cookies,
/// each bound to the signed-in account.
/// </summary>
/// <remarks>
/// Both are sealed with data protection, so a browser can neither read nor forge them, and bound to the account they
/// were written for, so a cookie carried into another account's session reads as invalid. Neither is evidence of
/// anything on its own: the selection is confirmed against the application before anything is forwarded.
/// </remarks>
/// <param name="dataProtectionProvider">The data protection provider.</param>
/// <param name="config">The auth proxy configuration.</param>
public sealed class RehearsalCookies(IDataProtectionProvider dataProtectionProvider, IOptionsMonitor<C.AuthProxy> config)
{
    /// <summary>The data protection purpose of the rehearsal cookie.</summary>
    public const string RehearsalPurpose = "Cratis.AuthProxy.SelectedRehearsal.v1";

    /// <summary>The data protection purpose of the availability overrides cookie.</summary>
    public const string OverridesPurpose = "Cratis.AuthProxy.AvailabilityOverrides.v1";

    readonly IDataProtector _rehearsal = dataProtectionProvider.CreateProtector(RehearsalPurpose);
    readonly IDataProtector _overrides = dataProtectionProvider.CreateProtector(OverridesPurpose);

    /// <summary>
    /// Removes the rehearsal selection.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    public static void DeleteRehearsal(HttpContext context) => context.Response.Cookies.Delete(Cookies.Rehearsal, Options(context));

    /// <summary>
    /// Removes the availability overrides.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    public static void DeleteOverrides(HttpContext context) => context.Response.Cookies.Delete(Cookies.AvailabilityOverrides, Options(context));

    /// <summary>
    /// Reads the selected rehearsal.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="invalid">Whether a cookie was sent that is not valid for the signed-in account.</param>
    /// <returns>The rehearsal, or <see langword="null"/> when none is selected or the cookie is not valid.</returns>
    public string? ReadRehearsal(HttpContext context, out bool invalid) =>
        Read(context, Cookies.Rehearsal, _rehearsal, RehearsalName.IsValid, out invalid);

    /// <summary>
    /// Reads the availability overrides.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="invalid">Whether a cookie was sent that is not valid for the signed-in account.</param>
    /// <returns>The overrides, or <see langword="null"/> when none are set or the cookie is not valid.</returns>
    public string? ReadOverrides(HttpContext context, out bool invalid) =>
        Read(context, Cookies.AvailabilityOverrides, _overrides, AvailabilityOverridesValue.IsWellFormed, out invalid);

    /// <summary>
    /// Writes the selected rehearsal for the signed-in account.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="rehearsal">The confirmed rehearsal.</param>
    /// <returns><see langword="true"/> when written; <see langword="false"/> when the session names no account.</returns>
    public bool WriteRehearsal(HttpContext context, string rehearsal) =>
        RehearsalName.IsValid(rehearsal) && Write(context, Cookies.Rehearsal, _rehearsal, rehearsal);

    /// <summary>
    /// Writes the availability overrides for the signed-in account.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="overrides">The overrides text.</param>
    /// <returns><see langword="true"/> when written; <see langword="false"/> when the session names no account.</returns>
    public bool WriteOverrides(HttpContext context, string overrides) =>
        AvailabilityOverridesValue.IsWellFormed(overrides) && Write(context, Cookies.AvailabilityOverrides, _overrides, overrides);

    static CookieOptions Options(HttpContext context) => new()
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Secure = context.Request.IsHttps,
        Path = "/",
    };

    static bool MatchesAccount(RehearsalCookiePayload payload, IdentityAccountBinding account) =>
        string.Equals(payload.Kind, account.Kind, StringComparison.Ordinal)
        && string.Equals(payload.ProviderKey, account.ProviderKey, StringComparison.Ordinal)
        && string.Equals(payload.Issuer, account.Issuer, StringComparison.Ordinal)
        && string.Equals(payload.Subject, account.Subject, StringComparison.Ordinal);

    string? Read(HttpContext context, string name, IDataProtector protector, Func<string?, bool> isValid, out bool invalid)
    {
        invalid = false;
        if (!context.Request.Cookies.TryGetValue(name, out var value) || string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        invalid = true;
        if (!TryGetAccount(context, out var account))
        {
            return null;
        }

        try
        {
            var payload = JsonSerializer.Deserialize<RehearsalCookiePayload>(protector.Unprotect(value));
            if (payload is null || !isValid(payload.Value) || !MatchesAccount(payload, account))
            {
                return null;
            }

            invalid = false;
            return payload.Value;
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    bool Write(HttpContext context, string name, IDataProtector protector, string value)
    {
        if (!TryGetAccount(context, out var account))
        {
            return false;
        }

        var payload = new RehearsalCookiePayload(value, account.Kind, account.ProviderKey, account.Issuer, account.Subject);
        context.Response.Cookies.Append(name, protector.Protect(JsonSerializer.Serialize(payload)), Options(context));
        return true;
    }

    bool TryGetAccount(HttpContext context, out IdentityAccountBinding account)
    {
        account = null!;
        var principal = context.BuildClientPrincipal();
        return principal is not null
            && IdentityAccountBinding.TryCreate(principal, config.CurrentValue.Authentication.TotalProviderCount, out account);
    }
}
