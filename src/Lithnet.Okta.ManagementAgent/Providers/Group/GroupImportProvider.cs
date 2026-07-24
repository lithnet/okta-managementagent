using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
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
        private Stopwatch consumerTimer;
        private Stopwatch producerTimer;
        private long consumedGroupCount;
        private long memberElapsedTicks;
        private long memberFailureCount;
        private long memberRequestCount;
        private long memberValueCount;
        private long producedGroupCount;
        private long groupUpdateHighestTicks = 0;
        private long groupMemberUpdateHighestTicks = 0;
        private GroupWatermark inboundWatermark;

        protected override int ImportConcurrency => Math.Max(1, this.maConfig.GroupImportConcurrency);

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
                Stopwatch requestTimer = Stopwatch.StartNew();
                Interlocked.Increment(ref this.memberRequestCount);

                try
                {
                    await foreach (User user in this.groupApi.ListGroupUsers(item.Id, cancellationToken: cancellationToken).WithCancellation(cancellationToken))
                    {
                        members.Add(user.Id);
                    }
                }
                catch
                {
                    Interlocked.Increment(ref this.memberFailureCount);
                    throw;
                }
                finally
                {
                    requestTimer.Stop();
                    Interlocked.Add(ref this.memberElapsedTicks, requestTimer.ElapsedTicks);
                }

                Interlocked.Add(ref this.memberValueCount, members.Count);
                this.logger.LogDebug("Retrieved {MemberCount} members for group {GroupId} in {ElapsedMilliseconds} ms", members.Count, item.Id, requestTimer.ElapsedMilliseconds);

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

        protected override async IAsyncEnumerable<Group> GetObjectsAsync(string watermark, [EnumeratorCancellation] CancellationToken cancellationToken)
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
            IAsyncEnumerable<Group> groups = this.groupApi.ListGroups(filter: filter, limit: pageSize, cancellationToken: cancellationToken);

            await foreach (Group group in groups.WithCancellation(cancellationToken))
            {
                long groupCount = Interlocked.Increment(ref this.producedGroupCount);

                if (groupCount == 1)
                {
                    this.logger.LogInformation("Received the first group from Okta after {ElapsedMilliseconds} ms", this.producerTimer.ElapsedMilliseconds);
                }

                yield return group;
            }
        }

        protected override Task<ObjectModificationType> GetObjectModificationTypeAsync(Group item)
        {
            return Task.FromResult(this.GetObjectModificationType(item));
        }

        protected override Task PrepareObjectForImportAsync(Group item, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref this.consumedGroupCount);
            InterlockedHelpers.InterlockedMax(ref this.groupUpdateHighestTicks, item.LastUpdated.UtcDateTime.Ticks);
            InterlockedHelpers.InterlockedMax(ref this.groupMemberUpdateHighestTicks, item.LastMembershipUpdated.UtcDateTime.Ticks);

            return Task.CompletedTask;
        }

        protected override Task OnInitializeAsync()
        {
            this.consumedGroupCount = 0;
            this.memberElapsedTicks = 0;
            this.memberFailureCount = 0;
            this.memberRequestCount = 0;
            this.memberValueCount = 0;
            this.producedGroupCount = 0;
            this.consumerTimer = null;
            this.producerTimer = null;
            return Task.CompletedTask;
        }

        protected override Task OnStartProducerAsync()
        {
            this.producerTimer = Stopwatch.StartNew();

            if (this.maConfig.GroupListPageSize > 0)
            {
                this.logger.LogInformation("Requesting groups from Okta with a configured page size of {PageSize}", this.maConfig.GroupListPageSize);
            }
            else
            {
                this.logger.LogInformation("Requesting groups from Okta using the Okta SDK default page size");
            }

            return Task.CompletedTask;
        }

        protected override Task OnCompleteProducerAsync()
        {
            this.producerTimer.Stop();
            this.logger.LogInformation("Okta group enumeration returned {GroupCount} groups in {ElapsedMilliseconds} ms", this.producedGroupCount, this.producerTimer.ElapsedMilliseconds);
            return Task.CompletedTask;
        }

        protected override Task OnStartConsumerAsync()
        {
            this.consumerTimer = Stopwatch.StartNew();
            SchemaType groupType = this.ImportContext.Types.Types["group"];

            this.logger.LogInformation("Processing groups with a maximum concurrency of {ImportConcurrency}", this.ImportConcurrency);

            if (groupType.Attributes.Any(attribute => attribute.Name == "member"))
            {
                this.logger.LogInformation("The selected group schema requires an additional membership API call per processed group");
            }
            else
            {
                this.logger.LogDebug("The selected group schema does not require per-group membership API calls");
            }

            return Task.CompletedTask;
        }

        protected override Task OnCompleteConsumerAsync()
        {
            this.consumerTimer.Stop();
            this.logger.LogInformation(
                "Group processing completed for {GroupCount} groups in {ElapsedMilliseconds} ms and produced {ConnectorSpaceEntryCount} connector-space entries. Group memberships: {MembershipRequestCount} requests, {MemberValueCount} values, {MembershipFailureCount} failures, {MembershipElapsedMilliseconds} ms",
                this.consumedGroupCount,
                this.consumerTimer.ElapsedMilliseconds,
                this.consumedGroupCount,
                this.memberRequestCount,
                this.memberValueCount,
                this.memberFailureCount,
                ConvertStopwatchTicksToMilliseconds(this.memberElapsedTicks));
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

        private static long ConvertStopwatchTicksToMilliseconds(long ticks)
        {
            return (long)Math.Round(ticks * 1000D / Stopwatch.Frequency);
        }

    }
}
