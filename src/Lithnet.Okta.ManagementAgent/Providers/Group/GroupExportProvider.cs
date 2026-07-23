using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Lithnet.Ecma2Framework;
using Microsoft.Extensions.Logging;
using Microsoft.MetadirectoryServices;
using Okta.Sdk.Api;
using Okta.Sdk.Model;

namespace Lithnet.Okta.ManagementAgent
{
    internal class GroupExportProvider : IObjectExportProvider
    {
        private readonly IGroupApi groupApi;
        private readonly ILogger<GroupExportProvider> logger;

        public GroupExportProvider(OktaClientProvider clientProvider, ILogger<GroupExportProvider> logger)
        {
            this.groupApi = clientProvider.GetGroupApi();
            this.logger = logger;
        }

        public Task InitializeAsync(ExportContext context)
        {
            return Task.CompletedTask;
        }

        public Task<bool> CanExportAsync(CSEntryChange csentry)
        {
            return Task.FromResult(csentry.ObjectType == "group");
        }

        public Task<CSEntryChangeResult> PutCSEntryChangeAsync(CSEntryChange csentry, CancellationToken token)
        {
            switch (csentry.ObjectModificationType)
            {
                case ObjectModificationType.Add:
                    return this.PutCSEntryChangeAddAsync(csentry, token);

                case ObjectModificationType.Delete:
                    return this.PutCSEntryChangeDeleteAsync(csentry, token);

                case ObjectModificationType.Update:
                    return this.PutCSEntryChangeUpdateAsync(csentry, token);

                default:
                case ObjectModificationType.None:
                case ObjectModificationType.Replace:
                case ObjectModificationType.Unconfigured:
                    throw new InvalidOperationException($"Unknown or unsupported modification type: {csentry.ObjectModificationType} on object {csentry.DN}");
            }
        }

        private async Task<CSEntryChangeResult> PutCSEntryChangeDeleteAsync(CSEntryChange csentry, CancellationToken token)
        {
            await this.groupApi.DeleteGroupAsync(csentry.DN, token);
            return CSEntryChangeResult.Create(csentry.Identifier, null, MAExportError.Success);
        }

        private async Task<CSEntryChangeResult> PutCSEntryChangeAddAsync(CSEntryChange csentry, CancellationToken token)
        {
            AddGroupRequest request = new AddGroupRequest
            {
                Profile = new OktaUserGroupProfile(),
            };
            IList<string> members = new List<string>();

            foreach (AttributeChange change in csentry.AttributeChanges)
            {
                if (change.Name == "name")
                {
                    request.Profile.Name = change.GetValueAdd<string>();
                }
                else if (change.Name == "description")
                {
                    request.Profile.Description = change.GetValueAdd<string>();
                }
                else if (change.Name == "member")
                {
                    members = change.GetValueAdds<string>();
                }
            }

            Group result = await this.groupApi.AddGroupAsync(request, token);

            foreach (string member in members)
            {
                await this.groupApi.AssignUserToGroupAsync(result.Id, member, token);
            }

            List<AttributeChange> anchorChanges = new List<AttributeChange>();
            anchorChanges.Add(AttributeChange.CreateAttributeAdd("id", result.Id));

            return CSEntryChangeResult.Create(csentry.Identifier, anchorChanges, MAExportError.Success);
        }

        private async Task<CSEntryChangeResult> PutCSEntryChangeUpdateAsync(CSEntryChange csentry, CancellationToken token)
        {
            Group group = null;
            OktaUserGroupProfile profile = null;

            foreach (AttributeChange change in csentry.AttributeChanges)
            {
                if (change.Name == "name")
                {
                    if (group == null)
                    {
                        group = await this.groupApi.GetGroupAsync(csentry.DN, token);
                        profile = GetWritableProfile(group);
                    }

                    profile.Name = change.GetValueAdd<string>();
                }
                else if (change.Name == "description")
                {
                    if (group == null)
                    {
                        group = await this.groupApi.GetGroupAsync(csentry.DN, token);
                        profile = GetWritableProfile(group);
                    }

                    profile.Description = change.GetValueAdd<string>();
                }
                else if (change.Name == "member")
                {
                    foreach (string add in change.GetValueAdds<string>())
                    {
                        await this.groupApi.AssignUserToGroupAsync(csentry.DN, add, token);
                    }

                    foreach (string delete in change.GetValueDeletes<string>())
                    {
                        await this.groupApi.UnassignUserFromGroupAsync(csentry.DN, delete, token);
                    }
                }
            }

            if (group != null)
            {
                await this.groupApi.ReplaceGroupAsync(csentry.DN, new AddGroupRequest { Profile = profile }, token);
            }

            return CSEntryChangeResult.Create(csentry.Identifier, null, MAExportError.Success);
        }

        private static OktaUserGroupProfile GetWritableProfile(Group group)
        {
            if (group == null)
            {
                throw new InvalidOperationException("Okta returned no group for the requested update.");
            }

            if (group.Profile == null || group.Profile.ActualInstance == null)
            {
                throw new InvalidOperationException($"Okta group '{group.Id}' did not contain a profile.");
            }

            OktaUserGroupProfile profile = group.Profile.ActualInstance as OktaUserGroupProfile;

            if (profile == null)
            {
                throw new InvalidOperationException($"Okta group '{group.Id}' is not an Okta-managed group and its profile cannot be updated by this management agent.");
            }

            return profile;
        }
    }
}
