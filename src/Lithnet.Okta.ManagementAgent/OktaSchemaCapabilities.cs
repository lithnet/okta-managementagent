using System;
using System.Collections.Generic;

namespace Lithnet.Okta.ManagementAgent
{
    internal sealed class OktaSchemaCapabilities
    {
        private OktaSchemaCapabilities(bool includeUsers, bool allowUserExport, bool includeGroups, bool allowGroupExport)
        {
            this.IncludeUsers = includeUsers;
            this.AllowUserExport = allowUserExport;
            this.IncludeGroups = includeGroups;
            this.AllowGroupExport = allowGroupExport;
        }

        internal bool IncludeUsers { get; }

        internal bool AllowUserExport { get; }

        internal bool IncludeGroups { get; }

        internal bool AllowGroupExport { get; }

        internal static OktaSchemaCapabilities CreateForApiToken()
        {
            return new OktaSchemaCapabilities(true, true, true, true);
        }

        internal static OktaSchemaCapabilities CreateForOAuth(IReadOnlyCollection<string> grantedScopes)
        {
            if (grantedScopes == null)
            {
                throw new ArgumentNullException(nameof(grantedScopes));
            }

            HashSet<string> scopes = new HashSet<string>(grantedScopes, StringComparer.Ordinal);

            if (!scopes.Contains(OktaOAuthScopes.SchemasRead))
            {
                throw new InvalidOperationException($"The Okta OAuth service app must be granted '{OktaOAuthScopes.SchemasRead}' so the management agent can discover the MIM schema.");
            }

            bool allowUserExport = scopes.Contains(OktaOAuthScopes.UsersManage);
            bool includeUsers = allowUserExport || scopes.Contains(OktaOAuthScopes.UsersRead);
            bool allowGroupExport = scopes.Contains(OktaOAuthScopes.GroupsManage);
            bool includeGroups = allowGroupExport || scopes.Contains(OktaOAuthScopes.GroupsRead);

            if (!includeUsers && !includeGroups)
            {
                throw new InvalidOperationException($"The Okta OAuth service app must be granted at least one supported object scope: '{OktaOAuthScopes.UsersRead}', '{OktaOAuthScopes.UsersManage}', '{OktaOAuthScopes.GroupsRead}', or '{OktaOAuthScopes.GroupsManage}'.");
            }

            return new OktaSchemaCapabilities(includeUsers, allowUserExport, includeGroups, allowGroupExport);
        }
    }
}
