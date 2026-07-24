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
    internal class UserImportProvider : ProducerConsumerImportProvider<User>
    {
        private static readonly string SupportedUserStatusFilter = CreateSupportedUserStatusFilter();
        private readonly IUserApi userApi;
        private readonly IUserFactorApi userFactorApi;
        private readonly GlobalOptions globalOptions;
        private readonly OktaMAConfigSection maConfig;
        private readonly ILogger<UserImportProvider> logger;
        private long userHighestTicks = 0;
        private string initialWatermarkValue;

        public UserImportProvider(OktaClientProvider clientProvider, IOptions<GlobalOptions> globalOptions, IOptions<OktaMAConfigSection> maConfig, ILogger<UserImportProvider> logger)
            : base(logger)
        {
            this.userApi = clientProvider.GetUserApi();
            this.userFactorApi = clientProvider.GetUserFactorApi();
            this.globalOptions = globalOptions.Value;
            this.maConfig = maConfig.Value;
            this.logger = logger;
        }

        public override Task<bool> CanImportAsync(SchemaType type)
        {
            return Task.FromResult(type.Name == "user");
        }

        protected override async Task<AttributeChange> CreateAttributeChangeAsync(SchemaAttribute type, ObjectModificationType modificationType, User item, CancellationToken cancellationToken)
        {
            AttributeChange change = null;

            if (type.Name == "provider.name")
            {
                change = AttributeChange.CreateAttributeAdd(type.Name, TypeConverter.ConvertData(item.Credentials.Provider.Name, type.DataType));
            }
            else if (type.Name == "provider.type")
            {
                change = AttributeChange.CreateAttributeAdd(type.Name, TypeConverter.ConvertData(item.Credentials.Provider.Type.Value, type.DataType));
            }
            else if (type.Name == "suspended")
            {
                change = AttributeChange.CreateAttributeAdd(type.Name, item.Status == UserStatus.SUSPENDED);
            }
            else if (type.Name == "enrolledFactors")
            {
                List<object> items = new List<object>();
                await foreach (UserFactor factor in this.userFactorApi.ListFactors(item.Id, cancellationToken).WithCancellation(cancellationToken))
                {
                    items.Add($"{factor.Provider}/{factor.FactorType}");
                }

                if (items.Count > 0)
                {
                    change = AttributeChange.CreateAttributeAdd(type.Name, items);
                }
            }
            else if (type.Name == "availableFactors")
            {
                List<object> items = new List<object>();
                await foreach (UserFactorSupported factor in this.userFactorApi.ListSupportedFactors(item.Id, cancellationToken).WithCancellation(cancellationToken))
                {
                    items.Add($"{factor.Provider}/{factor.FactorType}");
                }

                if (items.Count > 0)
                {
                    change = AttributeChange.CreateAttributeAdd(type.Name, items);
                }
            }
            else
            {
                object value = OktaModelValueAccessor.GetUserValue(item, type.Name);

                if (value != null)
                {
                    if (value is IList list)
                    {
                        IList<object> values = new List<object>();

                        foreach (object item2 in list)
                        {
                            values.Add(TypeConverter.ConvertData(item2, type.DataType));
                        }

                        change = AttributeChange.CreateAttributeAdd(type.Name, values);
                    }
                    else
                    {
                        change = AttributeChange.CreateAttributeAdd(type.Name, TypeConverter.ConvertData(value, type.DataType));
                    }
                }
            }

            return change;
        }

        protected override Task<List<AnchorAttribute>> GetAnchorAttributesAsync(User item)
        {
            return Task.FromResult(new List<AnchorAttribute> { AnchorAttribute.Create("id", item.Id) });
        }

        protected override Task<string> GetDNAsync(User item)
        {
            return Task.FromResult(item.Id);
        }

        protected override Task<ObjectModificationType> GetObjectModificationTypeAsync(User item)
        {
            return Task.FromResult(this.GetObjectModificationType(item));
        }

        protected override IAsyncEnumerable<User> GetObjectsAsync(string watermark, CancellationToken cancellationToken)
        {
            IAsyncEnumerable<User> users;

            this.initialWatermarkValue = watermark;

            if (this.ImportContext.InDelta)
            {
                string value = watermark ?? throw new WarningNoWatermarkException("No watermark was available to perform a delta import of user objects. Please run a full import");

                long ticks = long.Parse(value);
                DateTime dt = new DateTime(ticks);

                string filter = $"(lastUpdated gt \"{dt.ToSmartString()}Z\")";

                if (this.globalOptions.UserDeprovisioningAction == "Delete")
                {
                    filter += $" and{SupportedUserStatusFilter}";
                }

                users = this.userApi.ListUsers(filter: filter, limit: this.maConfig.UserListPageSize, cancellationToken: cancellationToken);
            }
            else
            {
                string filter = null;

                if (this.globalOptions.UserDeprovisioningAction == "Delete")
                {
                    filter = SupportedUserStatusFilter;
                }

                users = this.userApi.ListUsers(filter: filter, limit: this.maConfig.UserListPageSize, cancellationToken: cancellationToken);
            }

            return users;
        }

        protected override Task PrepareObjectForImportAsync(User item, CancellationToken cancellationToken)
        {
            InterlockedHelpers.InterlockedMax(ref this.userHighestTicks, item.LastUpdated.UtcDateTime.Ticks);

            return Task.CompletedTask;
        }

        private ObjectModificationType GetObjectModificationType(User user)
        {
            if (!this.ImportContext.InDelta)
            {
                if (this.globalOptions.UserDeprovisioningAction != "Delete")
                {
                    if ((user.Status == UserStatus.DEPROVISIONED ||
                         user.TransitioningToStatus == User.TransitioningToStatusEnum.DEPROVISIONED) &&
                        user.TransitioningToStatus != User.TransitioningToStatusEnum.PROVISIONED)
                    {
                        this.logger.LogTrace($"Discarding {user.Id} as status is deprovisioned");
                        return ObjectModificationType.None;
                    }
                }

                return ObjectModificationType.Add;
            }

            if (this.globalOptions.UserDeprovisioningAction != "Delete")
            {
                if ((user.Status == UserStatus.DEPROVISIONED ||
                     user.TransitioningToStatus == User.TransitioningToStatusEnum.DEPROVISIONED) &&
                    user.TransitioningToStatus != User.TransitioningToStatusEnum.PROVISIONED)
                {
                    return ObjectModificationType.Delete;
                }
            }

            return ObjectModificationType.Replace;
        }

        private static string CreateSupportedUserStatusFilter()
        {
            UserStatus[] statuses = new UserStatus[]
            {
                UserStatus.LOCKEDOUT,
                UserStatus.RECOVERY,
                UserStatus.STAGED,
                UserStatus.PROVISIONED,
                UserStatus.ACTIVE,
                UserStatus.PASSWORDEXPIRED,
                UserStatus.DEPROVISIONED,
                UserStatus.SUSPENDED,
            };

            return $"({string.Join(" or ", statuses.Select(status => $"status eq \"{status.Value}\""))})";
        }

        public override Task<string> GetOutboundWatermark(SchemaType type, CancellationToken cancellationToken)
        {
            string wmv;

            if (this.userHighestTicks <= 0)
            {
                wmv = this.initialWatermarkValue;
            }
            else
            {
                wmv = this.userHighestTicks.ToString();
            }

            return Task.FromResult(wmv);
        }
    }
}
