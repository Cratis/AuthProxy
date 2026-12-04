// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Protects the expected account of a refused hand-off from disclosure and modification while it sits in the browser.
/// </summary>
public interface IExpectedAccountProtector
{
    /// <summary>
    /// Protects the expected account.
    /// </summary>
    /// <param name="state">The state to protect.</param>
    /// <returns>The protected value.</returns>
    string Protect(ExpectedAccountState state);

    /// <summary>
    /// Tries to recover a protected, unexpired expected account.
    /// </summary>
    /// <param name="protectedState">The protected value.</param>
    /// <param name="state">The recovered state when successful.</param>
    /// <returns><see langword="true"/> when the value is valid and has not expired; otherwise <see langword="false"/>.</returns>
    bool TryUnprotect(string protectedState, out ExpectedAccountState state);
}
