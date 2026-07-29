using System;
using System.Collections.Generic;
using System.Linq;

namespace Lithnet.Okta.ManagementAgent
{
    internal static class OktaOAuthScopes
    {
        internal const string UsersRead = "okta.users.read";

        internal const string UsersManage = "okta.users.manage";

        internal const string GroupsRead = "okta.groups.read";

        internal const string GroupsManage = "okta.groups.manage";

        internal const string SchemasRead = "okta.schemas.read";

        internal static IReadOnlyList<string> Requested { get; } = Array.AsReadOnly(new string[]
        {
            UsersRead,
            UsersManage,
            GroupsRead,
            GroupsManage,
            SchemasRead,
        });

        internal static IReadOnlyCollection<string> GetGrantedScopes(string returnedScope)
        {
            if (returnedScope == null)
            {
                // RFC 6749 section 5.1 allows the authorization server to omit scope when it is
                // identical to the requested scope. In that case, every requested scope was granted.
                return Array.AsReadOnly(Requested.ToArray());
            }

            if (string.IsNullOrWhiteSpace(returnedScope))
            {
                throw new InvalidOperationException("The Okta OAuth token response contained an empty scope value.");
            }

            HashSet<string> requestedScopes = new HashSet<string>(Requested, StringComparer.Ordinal);
            string[] returnedScopes = returnedScope.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);

            foreach (string scope in returnedScopes)
            {
                if (!requestedScopes.Contains(scope))
                {
                    throw new InvalidOperationException($"The Okta OAuth token response contained the unexpected scope '{scope}'.");
                }
            }

            return Array.AsReadOnly(returnedScopes.Distinct(StringComparer.Ordinal).ToArray());
        }
    }
}
