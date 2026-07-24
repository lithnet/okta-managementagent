using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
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
        private Stopwatch consumerTimer;
        private Stopwatch producerTimer;
        private long availableFactorElapsedTicks;
        private long availableFactorFailureCount;
        private long availableFactorRequestCount;
        private long availableFactorValueCount;
        private long consumedUserCount;
        private long discardedUserCount;
        private long enrolledFactorElapsedTicks;
        private long enrolledFactorFailureCount;
        private long enrolledFactorRequestCount;
        private long enrolledFactorValueCount;
        private long producedUserCount;
        private long userHighestTicks = 0;
        private string initialWatermarkValue;

        protected override int ImportConcurrency => Math.Max(1, this.maConfig.UserImportConcurrency);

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
                Stopwatch requestTimer = Stopwatch.StartNew();
                Interlocked.Increment(ref this.enrolledFactorRequestCount);

                try
                {
                    await foreach (UserFactor factor in this.userFactorApi.ListFactors(item.Id, cancellationToken).WithCancellation(cancellationToken))
                    {
                        items.Add($"{factor.Provider}/{factor.FactorType}");
                    }
                }
                catch
                {
                    Interlocked.Increment(ref this.enrolledFactorFailureCount);
                    throw;
                }
                finally
                {
                    requestTimer.Stop();
                    Interlocked.Add(ref this.enrolledFactorElapsedTicks, requestTimer.ElapsedTicks);
                }

                Interlocked.Add(ref this.enrolledFactorValueCount, items.Count);
                this.logger.LogDebug("Retrieved {FactorCount} enrolled factors for user {UserId} in {ElapsedMilliseconds} ms", items.Count, item.Id, requestTimer.ElapsedMilliseconds);

                if (items.Count > 0)
                {
                    change = AttributeChange.CreateAttributeAdd(type.Name, items);
                }
            }
            else if (type.Name == "availableFactors")
            {
                List<object> items = new List<object>();
                Stopwatch requestTimer = Stopwatch.StartNew();
                Interlocked.Increment(ref this.availableFactorRequestCount);

                try
                {
                    await foreach (UserFactorSupported factor in this.userFactorApi.ListSupportedFactors(item.Id, cancellationToken).WithCancellation(cancellationToken))
                    {
                        items.Add($"{factor.Provider}/{factor.FactorType}");
                    }
                }
                catch
                {
                    Interlocked.Increment(ref this.availableFactorFailureCount);
                    throw;
                }
                finally
                {
                    requestTimer.Stop();
                    Interlocked.Add(ref this.availableFactorElapsedTicks, requestTimer.ElapsedTicks);
                }

                Interlocked.Add(ref this.availableFactorValueCount, items.Count);
                this.logger.LogDebug("Retrieved {FactorCount} available factors for user {UserId} in {ElapsedMilliseconds} ms", items.Count, item.Id, requestTimer.ElapsedMilliseconds);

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

        protected override async IAsyncEnumerable<User> GetObjectsAsync(string watermark, [EnumeratorCancellation] CancellationToken cancellationToken)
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

            await foreach (User user in users.WithCancellation(cancellationToken))
            {
                long userCount = Interlocked.Increment(ref this.producedUserCount);

                if (userCount == 1)
                {
                    this.logger.LogInformation("Received the first user from Okta after {ElapsedMilliseconds} ms", this.producerTimer.ElapsedMilliseconds);
                }

                yield return user;
            }
        }

        protected override Task PrepareObjectForImportAsync(User item, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref this.consumedUserCount);
            InterlockedHelpers.InterlockedMax(ref this.userHighestTicks, item.LastUpdated.UtcDateTime.Ticks);

            return Task.CompletedTask;
        }

        protected override Task OnInitializeAsync()
        {
            this.availableFactorElapsedTicks = 0;
            this.availableFactorFailureCount = 0;
            this.availableFactorRequestCount = 0;
            this.availableFactorValueCount = 0;
            this.consumedUserCount = 0;
            this.discardedUserCount = 0;
            this.enrolledFactorElapsedTicks = 0;
            this.enrolledFactorFailureCount = 0;
            this.enrolledFactorRequestCount = 0;
            this.enrolledFactorValueCount = 0;
            this.producedUserCount = 0;
            this.consumerTimer = null;
            this.producerTimer = null;
            return Task.CompletedTask;
        }

        protected override Task OnStartProducerAsync()
        {
            this.producerTimer = Stopwatch.StartNew();
            this.logger.LogInformation("Requesting users from Okta with a configured page size of {PageSize}", this.maConfig.UserListPageSize);
            return Task.CompletedTask;
        }

        protected override Task OnCompleteProducerAsync()
        {
            this.producerTimer.Stop();
            this.logger.LogInformation("Okta user enumeration returned {UserCount} users in {ElapsedMilliseconds} ms", this.producedUserCount, this.producerTimer.ElapsedMilliseconds);
            return Task.CompletedTask;
        }

        protected override Task OnStartConsumerAsync()
        {
            this.consumerTimer = Stopwatch.StartNew();
            SchemaType userType = this.ImportContext.Types.Types["user"];
            int factorRequestsPerUser = 0;

            this.logger.LogInformation("Processing users with a maximum concurrency of {ImportConcurrency}", this.ImportConcurrency);

            if (userType.Attributes.Any(attribute => attribute.Name == "enrolledFactors"))
            {
                factorRequestsPerUser++;
            }

            if (userType.Attributes.Any(attribute => attribute.Name == "availableFactors"))
            {
                factorRequestsPerUser++;
            }

            if (factorRequestsPerUser > 0)
            {
                this.logger.LogInformation("The selected user schema requires up to {FactorRequestCount} additional factor API calls per processed user", factorRequestsPerUser);
            }
            else
            {
                this.logger.LogDebug("The selected user schema does not require per-user factor API requests");
            }

            return Task.CompletedTask;
        }

        protected override Task OnCompleteConsumerAsync()
        {
            this.consumerTimer.Stop();
            this.logger.LogInformation(
                "User processing completed for {UserCount} users in {ElapsedMilliseconds} ms and produced {ConnectorSpaceEntryCount} connector-space entries; {DiscardedUserCount} users were discarded. Enrolled factors: {EnrolledRequestCount} requests, {EnrolledFactorCount} values, {EnrolledFailureCount} failures, {EnrolledElapsedMilliseconds} ms. Available factors: {AvailableRequestCount} requests, {AvailableFactorCount} values, {AvailableFailureCount} failures, {AvailableElapsedMilliseconds} ms",
                this.consumedUserCount,
                this.consumerTimer.ElapsedMilliseconds,
                this.consumedUserCount - this.discardedUserCount,
                this.discardedUserCount,
                this.enrolledFactorRequestCount,
                this.enrolledFactorValueCount,
                this.enrolledFactorFailureCount,
                ConvertStopwatchTicksToMilliseconds(this.enrolledFactorElapsedTicks),
                this.availableFactorRequestCount,
                this.availableFactorValueCount,
                this.availableFactorFailureCount,
                ConvertStopwatchTicksToMilliseconds(this.availableFactorElapsedTicks));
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
                        Interlocked.Increment(ref this.discardedUserCount);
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

        private static long ConvertStopwatchTicksToMilliseconds(long ticks)
        {
            return (long)Math.Round(ticks * 1000D / Stopwatch.Frequency);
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
