// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Asks the application whether the signed-in caller may run in a rehearsal, and with which availability override
/// permission, at its <c language="text">/.cratis/rehearsals/selectable</c> endpoint.
/// </summary>
public interface IRehearsalConfirmations
{
    /// <summary>
    /// Confirms a rehearsal, or production, for the signed-in caller in the request's tenant.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/> of the caller.</param>
    /// <param name="rehearsal">The rehearsal to confirm, or <see langword="null"/> for production.</param>
    /// <param name="purpose">Why the confirmation is asked for. A revalidation may be answered from a recent confirmation.</param>
    /// <returns>The application's answer.</returns>
    Task<RehearsalConfirmation> Confirm(HttpContext context, string? rehearsal, RehearsalConfirmationPurpose purpose);
}
