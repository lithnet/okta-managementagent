using System;
using System.Collections.Generic;

namespace Lithnet.Okta.ManagementAgent
{
    internal static class OktaOAuthScopes
    {
        internal static IReadOnlyList<string> ManagementAgent { get; } = Array.AsReadOnly(new string[]
        {
            "okta.users.manage",
            "okta.groups.manage",
            "okta.schemas.read",
        });
    }
}
