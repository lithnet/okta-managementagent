using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Lithnet.Ecma2Framework;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.MetadirectoryServices;
using Okta.Sdk.Api;
using Okta.Sdk.Model;

namespace Lithnet.Okta.ManagementAgent
{
    internal class UserExportProvider : IObjectExportProvider
    {
        private ExportContext context;
        private readonly IUserApi userApi;
        private readonly IUserLifecycleApi userLifecycleApi;
        private readonly GlobalOptions globalOptions;
        private readonly ILogger<UserExportProvider> logger;

        public UserExportProvider(OktaClientProvider clientProvider, IOptions<GlobalOptions> globalOptions, ILogger<UserExportProvider> logger)
        {
            this.userApi = clientProvider.GetUserApi();
            this.userLifecycleApi = clientProvider.GetUserLifecycleApi();
            this.globalOptions = globalOptions.Value;
            this.logger = logger;
        }

        public Task<bool> CanExportAsync(CSEntryChange csentry)
        {
            return Task.FromResult(csentry.ObjectType == "user");
        }

        public Task InitializeAsync(ExportContext context)
        {
            this.context = context;
            return Task.CompletedTask;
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

                case ObjectModificationType.Unconfigured:
                case ObjectModificationType.None:
                case ObjectModificationType.Replace:
                default:
                    throw new InvalidOperationException($"Unknown or unsupported modification type: {csentry.ObjectModificationType} on object {csentry.DN}");
            }
        }

        private async Task<CSEntryChangeResult> PutCSEntryChangeDeleteAsync(CSEntryChange csentry, CancellationToken token)
        {
            User user = await this.userApi.GetUserAsync(csentry.DN, cancellationToken: token);

            if (user.Status == null || !string.Equals(user.Status.Value, "DEPROVISIONED", StringComparison.Ordinal))
            {
                await this.userLifecycleApi.DeactivateUserAsync(csentry.DN, cancellationToken: token);
            }

            if (this.globalOptions.UserDeprovisioningAction == "Delete")
            {
                await this.userApi.DeleteUserAsync(csentry.DN, cancellationToken: token);
            }

            return CSEntryChangeResult.Create(csentry.Identifier, null, MAExportError.Success);
        }

        private async Task<CSEntryChangeResult> PutCSEntryChangeAddAsync(CSEntryChange csentry, CancellationToken token)
        {
            AuthenticationProviderWritable provider = new AuthenticationProviderWritable
            {
                Type = AuthenticationProviderTypeWritable.OKTA,
            };

            UserProfile profile = new UserProfile();
            bool suspend = false;
            string newPassword = null;

            foreach (AttributeChange change in csentry.AttributeChanges)
            {
                if (change.Name == "provider.type")
                {
                    provider.Type = new AuthenticationProviderTypeWritable(change.GetValueAdd<string>());
                    this.logger.LogInformation($"Set {change.Name} to {provider.Type ?? "<null>"}");
                }
                else if (change.Name == "provider.name")
                {
                    provider.Name = change.GetValueAdd<string>();
                    this.logger.LogInformation($"Set {change.Name} to {provider.Name ?? "<null>"}");
                }
                else if (change.Name == "suspended")
                {
                    suspend = change.GetValueAdd<bool>();
                }
                else if (change.Name == "export_password")
                {
                    newPassword = change.GetValueAdd<string>();
                }
                else
                {
                    if (change.IsMultiValued)
                    {
                        OktaModelValueAccessor.SetUserProfileValue(profile, change.Name, change.GetValueAdds<object>());
                    }
                    else
                    {
                        object value = change.GetValueAdd<object>();
                        OktaModelValueAccessor.SetUserProfileValue(profile, change.Name, value);
                        this.logger.LogInformation($"Set {change.Name} to {value ?? "<null>"}");
                    }
                }
            }

            CreateUserRequest request = new CreateUserRequest
            {
                Profile = profile,
                Credentials = new UserCredentialsWritable(),
            };

            if (newPassword != null)
            {
                request.Credentials.Password = new PasswordCredential
                {
                    Value = newPassword,
                };
            }
            else
            {
                request.Credentials.Provider = provider;
            }

            User result = await this.userApi.CreateUserAsync(request, activate: false, provider: newPassword == null, cancellationToken: token);

            if (this.globalOptions.ActivateNewUsers)
            {
                await this.userLifecycleApi.ActivateUserAsync(result.Id, this.globalOptions.SendActivationEmailToNewUsers, token);
            }

            if (suspend)
            {
                await this.userLifecycleApi.SuspendUserAsync(result.Id, token);
            }

            List<AttributeChange> anchorChanges = new List<AttributeChange>();
            anchorChanges.Add(AttributeChange.CreateAttributeAdd("id", result.Id));

            return CSEntryChangeResult.Create(csentry.Identifier, anchorChanges, MAExportError.Success);
        }

        private async Task<CSEntryChangeResult> PutCSEntryChangeUpdateAsync(CSEntryChange csentry, CancellationToken token)
        {
            User user;

            if (UserExportProvider.RequiresFullUserFetch(csentry.AttributeChanges))
            {
                this.logger.LogTrace($"Getting user {csentry.DN} for FULL update");
                user = await this.userApi.GetUserAsync(csentry.DN, cancellationToken: token);
            }
            else
            {
                user = new User();
                user.Profile = new UserProfile();
            }

            foreach (AttributeChange change in csentry.AttributeChanges)
            {
                if (change.Name == "suspended")
                {
                    bool suspend;

                    if (change.ModificationType == AttributeModificationType.Delete)
                    {
                        suspend = false;
                    }
                    else
                    {
                        suspend = change.GetValueAdd<bool>();
                    }

                    if (user.Status != null && string.Equals(user.Status.Value, "ACTIVE", StringComparison.Ordinal) && suspend)
                    {
                        this.logger.LogInformation($"Suspending user {csentry.DN}");
                        await this.userLifecycleApi.SuspendUserAsync(csentry.DN, token);
                    }
                    else if (user.Status != null && string.Equals(user.Status.Value, "SUSPENDED", StringComparison.Ordinal) && !suspend)
                    {
                        this.logger.LogInformation($"Unsuspending user {csentry.DN}");
                        await this.userLifecycleApi.UnsuspendUserAsync(csentry.DN, token);
                    }
                }
                else
                {
                    if (change.IsMultiValued)
                    {
                        object existingValue = OktaModelValueAccessor.GetUserProfileValue(user.Profile, change.Name);
                        IList<object> existingItems = OktaModelValueAccessor.ToObjectList(existingValue);
                        IList<object> newList = change.ApplyAttributeChanges((IList)existingItems);
                        OktaModelValueAccessor.SetUserProfileValue(user.Profile, change.Name, newList);

                        this.logger.LogInformation($"{change.ModificationType} {change.Name} -> {newList.Count} items");
                    }
                    else
                    {
                        object value = change.GetValueAdd<object>();
                        OktaModelValueAccessor.SetUserProfileValue(user.Profile, change.Name, value);
                        this.logger.LogInformation($"{change.ModificationType} {change.Name} -> {value ?? "<null>"}");
                    }
                }
            }

            UpdateUserRequest updateRequest = new UpdateUserRequest { Profile = user.Profile };
            await this.userApi.UpdateUserAsync(csentry.DN, updateRequest, cancellationToken: token);

            return CSEntryChangeResult.Create(csentry.Identifier, null, MAExportError.Success);
        }

        internal static bool RequiresFullUserFetch(IEnumerable<AttributeChange> changes)
        {
            return changes.Any(change =>
                change.ModificationType == AttributeModificationType.Delete
                || change.Name == "suspended"
                || change.IsMultiValued
                || change.DataType == AttributeType.Reference); // MIM can send a value delete for a single-valued reference that it does not know about.
        }
    }
}
