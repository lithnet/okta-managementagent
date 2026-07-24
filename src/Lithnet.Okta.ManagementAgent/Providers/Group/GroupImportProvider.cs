using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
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

    internal class GroupImportProvider : ProducerConsumerImportProvider<Group>
    {
        private readonly IGroupApi groupApi;
        private readonly ILogger<GroupImportProvider> logger;
        private readonly GlobalOptions globalOptions;
        private readonly OktaMAConfigSection maConfig;
        private long groupUpdateHighestTicks = 0;
        private long groupMemberUpdateHighestTicks = 0;
        private GroupWatermark inboundWatermark;

        public GroupImportProvider(OktaClientProvider oktaClientProvider, IOptions<GlobalOptions> globalOptions, IOptions<OktaMAConfigSection> maConfig, ILogger<GroupImportProvider> logger) : base(logger)
        {
            this.groupApi = oktaClientProvider.GetGroupApi();
            this.logger = logger;
            this.globalOptions = globalOptions.Value;
            this.maConfig = maConfig.Value;
        }


        public override Task<bool> CanImportAsync(SchemaType type)
        {
            return Task.FromResult(type.Name == "group");
        }

        protected override Task<List<AnchorAttribute>> GetAnchorAttributesAsync(Group item)
        {
            return Task.FromResult(new List<AnchorAttribute>() { AnchorAttribute.Create("id", item.Id) });
        }

        protected override async Task<AttributeChange> CreateAttributeChangeAsync(SchemaAttribute type, ObjectModificationType modificationType, Group item, CancellationToken cancellationToken)
        {
            if (type.Name == "member")
            {
                IList<object> members = new List<object>();

                await foreach (User user in this.groupApi.ListGroupUsers(item.Id, cancellationToken: cancellationToken).WithCancellation(cancellationToken))
                {
                    members.Add(user.Id);
                }

                if (modificationType == ObjectModificationType.Update)
                {
                    if (members.Count == 0)
                    {
                        return AttributeChange.CreateAttributeDelete(type.Name);
                    }
                    else
                    {
                        return AttributeChange.CreateAttributeReplace(type.Name, members);
                    }
                }
                else
                {
                    return AttributeChange.CreateAttributeAdd(type.Name, members);
                }
            }
            else
            {
                object value = OktaModelValueAccessor.GetGroupValue(item, type.Name);

                if (modificationType == ObjectModificationType.Update)
                {
                    if (value == null)
                    {
                        return AttributeChange.CreateAttributeDelete(type.Name);
                    }
                    else
                    {
                        return AttributeChange.CreateAttributeReplace(type.Name, TypeConverter.ConvertData(value, type.DataType));
                    }
                }
                else
                {
                    if (value != null)
                    {
                        return AttributeChange.CreateAttributeAdd(type.Name, TypeConverter.ConvertData(value, type.DataType));
                    }
                }
            }

            return null;
        }

        protected override Task<string> GetDNAsync(Group item)
        {
            return Task.FromResult(item.Id);
        }

        protected override IAsyncEnumerable<Group> GetObjectsAsync(string watermark, CancellationToken cancellationToken)
        {
            if (watermark != null)
            {
                try
                {
                    this.inboundWatermark = JsonSerializer.Deserialize<GroupWatermark>(watermark);
                }
                catch (Exception ex)
                {
                    this.logger.LogError(ex, "Unable to deserialize watermark data");
                }
            }

            List<string> filterConditions = new List<string>();

            if (this.globalOptions.IncludeBuiltInGroups)
            {
                filterConditions.Add($"(type eq \"{GroupType.BUILTIN.Value}\")");
            }

            if (this.globalOptions.IncludeAppGroups)
            {
                filterConditions.Add($"(type eq \"{GroupType.APPGROUP.Value}\")");
            }

            filterConditions.Add($"(type eq \"{GroupType.OKTAGROUP.Value}\")");

            string filter = string.Join(" OR ", filterConditions);

            if (this.ImportContext.InDelta)
            {
                if (this.inboundWatermark?.LastUpdated == null || this.inboundWatermark?.LastMembershipUpdated == null)
                {
                    throw new WarningNoWatermarkException("The watermark was not present for the group import operation. Please run a full import.");
                }

                filter = $"({filter}) AND (lastUpdated gt \"{this.inboundWatermark.LastUpdated.ToSmartString()}Z\" or lastMembershipUpdated gt \"{this.inboundWatermark.LastMembershipUpdated.ToSmartString()}Z\")";
            }

            int? pageSize = this.maConfig.GroupListPageSize > 0 ? this.maConfig.GroupListPageSize : null;
            return this.groupApi.ListGroups(filter: filter, limit: pageSize, cancellationToken: cancellationToken);
        }

        protected override Task<ObjectModificationType> GetObjectModificationTypeAsync(Group item)
        {
            return Task.FromResult(this.GetObjectModificationType(item));
        }

        protected override Task PrepareObjectForImportAsync(Group item, CancellationToken cancellationToken)
        {
            InterlockedHelpers.InterlockedMax(ref this.groupUpdateHighestTicks, item.LastUpdated.UtcDateTime.Ticks);
            InterlockedHelpers.InterlockedMax(ref this.groupMemberUpdateHighestTicks, item.LastMembershipUpdated.UtcDateTime.Ticks);

            return Task.CompletedTask;
        }

        public override Task<string> GetOutboundWatermark(SchemaType type, CancellationToken cancellationToken)
        {
            GroupWatermark g = new GroupWatermark()
            {
                LastMembershipUpdated = this.groupMemberUpdateHighestTicks <= 0 ? this.inboundWatermark?.LastMembershipUpdated : new DateTime(this.groupMemberUpdateHighestTicks),
                LastUpdated = this.groupUpdateHighestTicks <= 0 ? this.inboundWatermark?.LastUpdated : new DateTime(this.groupUpdateHighestTicks)
            };

            return Task.FromResult(JsonSerializer.Serialize(g));
        }

        private ObjectModificationType GetObjectModificationType(Group group)
        {
            if (!this.ImportContext.InDelta)
            {
                return ObjectModificationType.Add;
            }

            if (group.Created.UtcDateTime > this.inboundWatermark.LastUpdated.Value)
            {
                return ObjectModificationType.Add;
            }

            return ObjectModificationType.Update;
        }

    }
}
