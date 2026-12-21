// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.Links;

/// <summary>
/// Records a confirming account in link challenge properties, as the link middleware does at confirmation.
/// </summary>
static class LinkConfirmingAccountProperties
{
    internal static AuthenticationProperties WithConfirmingAccount(
        this AuthenticationProperties properties,
        string userId = "confirming-user",
        string identityProvider = "original-provider")
    {
        properties.Items[LinkConfirmingAccount.UserIdKey] = userId;
        properties.Items[LinkConfirmingAccount.IdentityProviderKey] = identityProvider;
        return properties;
    }
}
