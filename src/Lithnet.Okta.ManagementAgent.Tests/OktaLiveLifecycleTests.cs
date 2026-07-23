using Lithnet.Ecma2Framework;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.MetadirectoryServices;
using Microsoft.MetadirectoryServices.DetachedObjectModel;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Api;
using Okta.Sdk.Client;
using Okta.Sdk.Model;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    [TestCategory("LiveIntegration")]
    public class OktaLiveLifecycleTests
    {
        [TestMethod]
        public async Task ApiTokenSchemaAndUserGroupLifecycleRoundTrip()
        {
            string orgUrl = Environment.GetEnvironmentVariable("OKTA_TEST_ORG_URL");
            string apiToken = Environment.GetEnvironmentVariable("OKTA_TEST_API_TOKEN");

            if (string.IsNullOrWhiteSpace(orgUrl) || string.IsNullOrWhiteSpace(apiToken))
            {
                Assert.Inconclusive("Set OKTA_TEST_ORG_URL and OKTA_TEST_API_TOKEN to run the live Okta lifecycle test.");
            }

            ConnectivityOptions connectivity = new ConnectivityOptions
            {
                AuthenticationMethod = OktaAuthenticationMethods.ApiToken,
                ApiKey = apiToken,
                TenantUrl = orgUrl,
                HttpClientTimeout = 120,
            };

            await RunLifecycleRoundTrip(connectivity);
        }

        [TestMethod]
        public async Task RawPrivateJwkSchemaAndUserGroupLifecycleRoundTrip()
        {
            ConnectivityOptions connectivity = new ConnectivityOptions
            {
                AuthenticationMethod = OktaAuthenticationMethods.OAuthPrivateJsonWebKey,
                TenantUrl = GetRequiredEnvironmentVariable("OKTA_TEST_ORG_URL"),
                OAuthClientId = GetRequiredEnvironmentVariable("OKTA_TEST_OAUTH_CLIENT_ID"),
                PrivateJsonWebKeyFile = GetRequiredEnvironmentVariable("OKTA_TEST_PRIVATE_JWK_FILE"),
                HttpClientTimeout = 120,
            };

            await RunLifecycleRoundTrip(connectivity);
        }

        [TestMethod]
        public async Task X509CertificateSchemaAndUserGroupLifecycleRoundTrip()
        {
            ConnectivityOptions connectivity = new ConnectivityOptions
            {
                AuthenticationMethod = OktaAuthenticationMethods.OAuthX509Certificate,
                TenantUrl = GetRequiredEnvironmentVariable("OKTA_TEST_ORG_URL"),
                OAuthClientId = GetRequiredEnvironmentVariable("OKTA_TEST_OAUTH_CLIENT_ID"),
                CertificateThumbprint = GetRequiredEnvironmentVariable("OKTA_TEST_LIFECYCLE_CERT_THUMBPRINT"),
                HttpClientTimeout = 120,
            };

            await RunLifecycleRoundTrip(connectivity);
        }

        private static async Task RunLifecycleRoundTrip(ConnectivityOptions connectivity)
        {
            GlobalOptions global = new GlobalOptions
            {
                ActivateNewUsers = true,
                SendActivationEmailToNewUsers = false,
                UserDeprovisioningAction = "Delete",
            };
            OktaClientProvider clientProvider = new OktaClientProvider(
                NullLogger<OktaClientProvider>.Instance,
                Options.Create(connectivity),
                Options.Create(new OktaMAConfigSection()));
            IUserApi userApi = clientProvider.GetUserApi();
            IGroupApi groupApi = clientProvider.GetGroupApi();
            IUserLifecycleApi userLifecycleApi = clientProvider.GetUserLifecycleApi();
            UserExportProvider userExporter = new UserExportProvider(clientProvider, Options.Create(global), NullLogger<UserExportProvider>.Instance);
            GroupExportProvider groupExporter = new GroupExportProvider(clientProvider, NullLogger<GroupExportProvider>.Instance);

            string unique = Guid.NewGuid().ToString("N");
            string login = $"lithnet-poc-{unique}@example.com";
            string userId = null;
            string groupId = null;

            try
            {
                Schema schema = await GetAndAssertSchemaFixtures(clientProvider);
                SchemaType userSchema = schema.Types["user"];
                SchemaType groupSchema = schema.Types["group"];
                TestableUserImportProvider userImporter = new TestableUserImportProvider(clientProvider, global);
                TestableGroupImportProvider groupImporter = new TestableGroupImportProvider(clientProvider, global);

                CSEntryChange addUser = CreateEntry("user", ObjectModificationType.Add, login);
                addUser.AttributeChanges.Add(CreateAddAttribute("login", AttributeType.String, false, login));
                addUser.AttributeChanges.Add(CreateAddAttribute("email", AttributeType.String, false, login));
                addUser.AttributeChanges.Add(CreateAddAttribute("firstName", AttributeType.String, false, "Lithnet"));
                addUser.AttributeChanges.Add(CreateAddAttribute("lastName", AttributeType.String, false, "POC"));
                addUser.AttributeChanges.Add(CreateAddAttribute("lithnetPocString", AttributeType.String, false, "created"));
                addUser.AttributeChanges.Add(CreateAddAttribute("lithnetPocInteger", AttributeType.Integer, false, 42L));
                addUser.AttributeChanges.Add(CreateAddAttribute("lithnetPocBoolean", AttributeType.Boolean, false, true));
                addUser.AttributeChanges.Add(CreateAddAttribute("lithnetPocStringArray", AttributeType.String, true, "alpha", "beta"));
                addUser.AttributeChanges.Add(CreateAddAttribute("export_password", AttributeType.String, false, "Qv!7gN2#pR9xL4"));

                CSEntryChangeResult addUserResult = await userExporter.PutCSEntryChangeAsync(addUser, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, addUserResult.ErrorCode);
                userId = addUserResult.AnchorAttributes["id"].GetValueAdd<string>();

                User createdUser = await userApi.GetUserAsync(userId);
                Assert.AreEqual("created", OktaModelValueAccessor.GetUserProfileValue(createdUser.Profile, "lithnetPocString"));
                Assert.AreEqual(42L, Convert.ToInt64(OktaModelValueAccessor.GetUserProfileValue(createdUser.Profile, "lithnetPocInteger")));
                Assert.IsTrue(Convert.ToBoolean(OktaModelValueAccessor.GetUserProfileValue(createdUser.Profile, "lithnetPocBoolean")));
                CollectionAssert.AreEquivalent(new List<object> { "alpha", "beta" }, OktaModelValueAccessor.ToObjectList(OktaModelValueAccessor.GetUserProfileValue(createdUser.Profile, "lithnetPocStringArray")).ToList());
                Assert.AreEqual("created", (await userImporter.MapAttributeAsync(userSchema.Attributes["lithnetPocString"], createdUser)).GetValueAdd<string>());
                Assert.AreEqual(42L, (await userImporter.MapAttributeAsync(userSchema.Attributes["lithnetPocInteger"], createdUser)).GetValueAdd<long>());
                Assert.IsTrue((await userImporter.MapAttributeAsync(userSchema.Attributes["lithnetPocBoolean"], createdUser)).GetValueAdd<bool>());
                CollectionAssert.AreEquivalent(new[] { "alpha", "beta" }, (await userImporter.MapAttributeAsync(userSchema.Attributes["lithnetPocStringArray"], createdUser)).GetValueAdds<string>().ToArray());

                CSEntryChange addGroup = CreateEntry("group", ObjectModificationType.Add, $"lithnet-poc-group-{unique}");
                addGroup.AttributeChanges.Add(CreateAddAttribute("name", AttributeType.String, false, $"lithnet-poc-group-{unique}"));
                addGroup.AttributeChanges.Add(CreateAddAttribute("description", AttributeType.String, false, "created"));
                addGroup.AttributeChanges.Add(CreateAddAttribute("member", AttributeType.Reference, true, userId));

                CSEntryChangeResult addGroupResult = await groupExporter.PutCSEntryChangeAsync(addGroup, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, addGroupResult.ErrorCode);
                groupId = addGroupResult.AnchorAttributes["id"].GetValueAdd<string>();
                Assert.IsTrue(await WaitForGroupMembership(groupApi, groupId, userId, true));
                Group createdGroup = await groupApi.GetGroupAsync(groupId);
                Assert.AreEqual($"lithnet-poc-group-{unique}", (await groupImporter.MapAttributeAsync(groupSchema.Attributes["name"], createdGroup)).GetValueAdd<string>());
                Assert.AreEqual("created", (await groupImporter.MapAttributeAsync(groupSchema.Attributes["description"], createdGroup)).GetValueAdd<string>());
                CollectionAssert.Contains((await groupImporter.MapAttributeAsync(groupSchema.Attributes["member"], createdGroup)).GetValueAdds<string>().ToList(), userId);

                IDictionary<string, string> fullImportWatermarks = await RunFullImportAndAssertTargets(clientProvider, global, schema, userId, groupId);
                await Task.Delay(1100);

                CSEntryChange suspendUser = CreateEntry("user", ObjectModificationType.Update, userId);
                suspendUser.AttributeChanges.Add(CreateReplaceAttribute("suspended", AttributeType.Boolean, false, true));
                CSEntryChangeResult suspendUserResult = await userExporter.PutCSEntryChangeAsync(suspendUser, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, suspendUserResult.ErrorCode);
                Assert.IsTrue(await WaitForUserStatus(userApi, userId, "SUSPENDED"));

                CSEntryChange unsuspendUser = CreateEntry("user", ObjectModificationType.Update, userId);
                unsuspendUser.AttributeChanges.Add(CreateReplaceAttribute("suspended", AttributeType.Boolean, false, false));
                CSEntryChangeResult unsuspendUserResult = await userExporter.PutCSEntryChangeAsync(unsuspendUser, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, unsuspendUserResult.ErrorCode);
                Assert.IsTrue(await WaitForUserStatus(userApi, userId, "ACTIVE"));

                CSEntryChange updateUser = CreateEntry("user", ObjectModificationType.Update, userId);
                updateUser.AttributeChanges.Add(CreateReplaceAttribute("firstName", AttributeType.String, false, "Updated"));
                updateUser.AttributeChanges.Add(CreateReplaceAttribute("lithnetPocString", AttributeType.String, false, "updated"));
                updateUser.AttributeChanges.Add(CreateReplaceAttribute("lithnetPocInteger", AttributeType.Integer, false, 84L));
                updateUser.AttributeChanges.Add(CreateReplaceAttribute("lithnetPocBoolean", AttributeType.Boolean, false, false));
                updateUser.AttributeChanges.Add(CreateUpdateAttribute("lithnetPocStringArray", AttributeType.String, true, new List<ValueChange>
                {
                    ValueChange.CreateValueDelete("alpha"),
                    ValueChange.CreateValueAdd("gamma"),
                }));
                CSEntryChangeResult updateUserResult = await userExporter.PutCSEntryChangeAsync(updateUser, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, updateUserResult.ErrorCode);

                User updatedUser = await userApi.GetUserAsync(userId);
                Assert.AreEqual("Updated", OktaModelValueAccessor.GetUserProfileValue(updatedUser.Profile, "firstName"));
                Assert.AreEqual("updated", OktaModelValueAccessor.GetUserProfileValue(updatedUser.Profile, "lithnetPocString"));
                Assert.AreEqual(84L, Convert.ToInt64(OktaModelValueAccessor.GetUserProfileValue(updatedUser.Profile, "lithnetPocInteger")));
                Assert.IsFalse(Convert.ToBoolean(OktaModelValueAccessor.GetUserProfileValue(updatedUser.Profile, "lithnetPocBoolean")));
                CollectionAssert.AreEquivalent(new List<object> { "beta", "gamma" }, OktaModelValueAccessor.ToObjectList(OktaModelValueAccessor.GetUserProfileValue(updatedUser.Profile, "lithnetPocStringArray")).ToList());

                CSEntryChange updateGroup = CreateEntry("group", ObjectModificationType.Update, groupId);
                updateGroup.AttributeChanges.Add(CreateReplaceAttribute("name", AttributeType.String, false, $"lithnet-poc-group-updated-{unique}"));
                updateGroup.AttributeChanges.Add(CreateReplaceAttribute("description", AttributeType.String, false, "updated"));
                updateGroup.AttributeChanges.Add(CreateUpdateAttribute("member", AttributeType.Reference, true, new List<ValueChange> { ValueChange.CreateValueDelete(userId) }));
                CSEntryChangeResult updateGroupResult = await groupExporter.PutCSEntryChangeAsync(updateGroup, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, updateGroupResult.ErrorCode);

                Group updatedGroup = await groupApi.GetGroupAsync(groupId);
                Assert.AreEqual($"lithnet-poc-group-updated-{unique}", OktaModelValueAccessor.GetGroupValue(updatedGroup, "name"));
                Assert.AreEqual("updated", OktaModelValueAccessor.GetGroupValue(updatedGroup, "description"));
                Assert.IsTrue(await WaitForGroupMembership(groupApi, groupId, userId, false));
                await WaitForDeltaImportAndAssertTargets(clientProvider, global, schema, fullImportWatermarks, userId, groupId);

                CSEntryChange restoreMembership = CreateEntry("group", ObjectModificationType.Update, groupId);
                restoreMembership.AttributeChanges.Add(CreateUpdateAttribute("member", AttributeType.Reference, true, new List<ValueChange> { ValueChange.CreateValueAdd(userId) }));
                await groupExporter.PutCSEntryChangeAsync(restoreMembership, CancellationToken.None);
                Assert.IsTrue(await WaitForGroupMembership(groupApi, groupId, userId, true));

                CSEntryChange deleteGroup = CreateEntry("group", ObjectModificationType.Delete, groupId);
                CSEntryChangeResult deleteGroupResult = await groupExporter.PutCSEntryChangeAsync(deleteGroup, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, deleteGroupResult.ErrorCode);
                groupId = null;

                CSEntryChange deleteUser = CreateEntry("user", ObjectModificationType.Delete, userId);
                CSEntryChangeResult deleteUserResult = await userExporter.PutCSEntryChangeAsync(deleteUser, CancellationToken.None);
                Assert.AreEqual(MAExportError.Success, deleteUserResult.ErrorCode);
                userId = null;
            }
            finally
            {
                try
                {
                    if (groupId != null)
                    {
                        await DeleteGroupIfPresent(groupApi, groupId);
                    }

                    if (userId != null)
                    {
                        await DeleteUserIfPresent(userApi, userLifecycleApi, userId);
                    }
                }
                finally
                {
                    clientProvider.Dispose();
                }
            }
        }

        private static string GetRequiredEnvironmentVariable(string name)
        {
            string value = Environment.GetEnvironmentVariable(name);

            if (string.IsNullOrWhiteSpace(value))
            {
                Assert.Inconclusive($"Set {name} to run the live Okta OAuth lifecycle test.");
            }

            return value;
        }

        private static CSEntryChange CreateEntry(string objectType, ObjectModificationType modificationType, string dn)
        {
            CSEntryChange entry = CSEntryChange.Create();
            entry.ObjectType = objectType;
            entry.ObjectModificationType = modificationType;
            entry.DN = dn;
            return entry;
        }

        private static AttributeChange CreateAddAttribute(string name, AttributeType dataType, bool isMultiValued, params object[] values)
        {
            List<ValueChange> valueChanges = values.Select(ValueChange.CreateValueAdd).ToList();
            return new AttributeChangeDetached(name, AttributeModificationType.Add, valueChanges, dataType, isMultiValued, false);
        }

        private static AttributeChange CreateReplaceAttribute(string name, AttributeType dataType, bool isMultiValued, object value)
        {
            return new AttributeChangeDetached(name, AttributeModificationType.Replace, new List<ValueChange> { ValueChange.CreateValueAdd(value) }, dataType, isMultiValued, false);
        }

        private static AttributeChange CreateUpdateAttribute(string name, AttributeType dataType, bool isMultiValued, IList<ValueChange> valueChanges)
        {
            return new AttributeChangeDetached(name, AttributeModificationType.Update, valueChanges, dataType, isMultiValued, false);
        }

        private static async Task<Schema> GetAndAssertSchemaFixtures(OktaClientProvider clientProvider)
        {
            SchemaProvider schemaProvider = new SchemaProvider(clientProvider, NullLogger<SchemaProvider>.Instance);
            Schema schema = await schemaProvider.GetMmsSchemaAsync();
            SchemaType user = schema.Types["user"];

            AssertSchemaAttribute(user, "lithnetPocString", AttributeType.String, false);
            AssertSchemaAttribute(user, "lithnetPocInteger", AttributeType.Integer, false);
            AssertSchemaAttribute(user, "lithnetPocBoolean", AttributeType.Boolean, false);
            AssertSchemaAttribute(user, "lithnetPocStringArray", AttributeType.String, true);
            return schema;
        }

        private static void AssertSchemaAttribute(SchemaType schemaType, string name, AttributeType dataType, bool isMultiValued)
        {
            SchemaAttribute attribute = schemaType.Attributes[name];
            Assert.AreEqual(dataType, attribute.DataType, name);
            Assert.AreEqual(isMultiValued, attribute.IsMultiValued, name);
            Assert.AreEqual(AttributeOperation.ImportExport, attribute.AllowedAttributeOperation, name);
        }

        private static async Task<bool> GroupContainsUser(IGroupApi groupApi, string groupId, string userId)
        {
            await foreach (User user in groupApi.ListGroupUsers(groupId))
            {
                if (string.Equals(user.Id, userId, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        private static async Task<bool> WaitForGroupMembership(IGroupApi groupApi, string groupId, string userId, bool expected)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            ApiException lastNotFoundException = null;
            bool readSucceeded = false;

            while (DateTime.UtcNow < deadline)
            {
                try
                {
                    bool actual = await GroupContainsUser(groupApi, groupId, userId);
                    readSucceeded = true;
                    lastNotFoundException = null;

                    if (actual == expected)
                    {
                        return true;
                    }
                }
                catch (ApiException ex) when (ex.ErrorCode == 404)
                {
                    lastNotFoundException = ex;
                }

                await Task.Delay(250);
            }

            if (!readSucceeded && lastNotFoundException != null)
            {
                throw lastNotFoundException;
            }

            return false;
        }

        private static async Task<bool> WaitForUserStatus(IUserApi userApi, string userId, string expectedStatus)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(15);

            while (DateTime.UtcNow < deadline)
            {
                User user = await userApi.GetUserAsync(userId);

                if (user.Status != null && string.Equals(user.Status.Value, expectedStatus, StringComparison.Ordinal))
                {
                    return true;
                }

                await Task.Delay(250);
            }

            return false;
        }

        private static async Task<IDictionary<string, string>> RunFullImportAndAssertTargets(
            OktaClientProvider clientProvider,
            GlobalOptions globalOptions,
            Schema schema,
            string userId,
            string groupId)
        {
            ImportContext context = CreateImportContext(schema, OperationType.Full);
            OktaMAConfigSection importOptions = CreatePagedImportOptions();
            UserImportProvider userImporter = new UserImportProvider(
                clientProvider,
                Options.Create(globalOptions),
                Options.Create(importOptions),
                NullLogger<UserImportProvider>.Instance);
            GroupImportProvider groupImporter = new GroupImportProvider(
                clientProvider,
                Options.Create(globalOptions),
                Options.Create(importOptions),
                NullLogger<GroupImportProvider>.Instance);
            CapturingCSEntryChangeCollection userEntries = new CapturingCSEntryChangeCollection();
            CapturingCSEntryChangeCollection groupEntries = new CapturingCSEntryChangeCollection();

            await Task.WhenAll(userImporter.InitializeAsync(context), groupImporter.InitializeAsync(context));
            await Task.WhenAll(
                userImporter.GetCSEntryChangesAsync(schema.Types["user"], userEntries, null, CancellationToken.None),
                groupImporter.GetCSEntryChangesAsync(schema.Types["group"], groupEntries, null, CancellationToken.None));

            AssertImportCollectionSucceeded(userEntries);
            AssertImportCollectionSucceeded(groupEntries);
            AssertImportedTarget(userEntries, userId, ObjectModificationType.Add);
            AssertImportedTarget(groupEntries, groupId, ObjectModificationType.Add);

            return new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["user"] = await userImporter.GetOutboundWatermark(schema.Types["user"], CancellationToken.None),
                ["group"] = await groupImporter.GetOutboundWatermark(schema.Types["group"], CancellationToken.None),
            };
        }

        private static async Task WaitForDeltaImportAndAssertTargets(
            OktaClientProvider clientProvider,
            GlobalOptions globalOptions,
            Schema schema,
            IDictionary<string, string> watermarks,
            string userId,
            string groupId)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(30);

            while (DateTime.UtcNow < deadline)
            {
                ImportContext context = CreateImportContext(schema, OperationType.Delta);
                OktaMAConfigSection importOptions = CreatePagedImportOptions();
                UserImportProvider userImporter = new UserImportProvider(
                    clientProvider,
                    Options.Create(globalOptions),
                    Options.Create(importOptions),
                    NullLogger<UserImportProvider>.Instance);
                GroupImportProvider groupImporter = new GroupImportProvider(
                    clientProvider,
                    Options.Create(globalOptions),
                    Options.Create(importOptions),
                    NullLogger<GroupImportProvider>.Instance);
                CapturingCSEntryChangeCollection userEntries = new CapturingCSEntryChangeCollection();
                CapturingCSEntryChangeCollection groupEntries = new CapturingCSEntryChangeCollection();

                await Task.WhenAll(userImporter.InitializeAsync(context), groupImporter.InitializeAsync(context));
                await Task.WhenAll(
                    userImporter.GetCSEntryChangesAsync(schema.Types["user"], userEntries, watermarks["user"], CancellationToken.None),
                    groupImporter.GetCSEntryChangesAsync(schema.Types["group"], groupEntries, watermarks["group"], CancellationToken.None));

                AssertImportCollectionSucceeded(userEntries);
                AssertImportCollectionSucceeded(groupEntries);

                CSEntryChange importedUser = userEntries.Entries.SingleOrDefault(entry => string.Equals(entry.DN, userId, StringComparison.Ordinal));
                CSEntryChange importedGroup = groupEntries.Entries.SingleOrDefault(entry => string.Equals(entry.DN, groupId, StringComparison.Ordinal));

                if (importedUser != null && importedGroup != null)
                {
                    Assert.AreEqual(ObjectModificationType.Replace, importedUser.ObjectModificationType);
                    Assert.AreEqual(ObjectModificationType.Update, importedGroup.ObjectModificationType);
                    return;
                }

                await Task.Delay(500);
            }

            Assert.Fail("The updated user and group did not both appear in the Okta delta imports before the timeout.");
        }

        private static ImportContext CreateImportContext(Schema schema, OperationType operationType)
        {
            OpenImportConnectionRunStep runStep = new OpenImportConnectionRunStep(
                null,
                operationType,
                100,
                null,
                null,
                null);
            return ImportContext.Create(runStep, schema);
        }

        private static OktaMAConfigSection CreatePagedImportOptions()
        {
            return new OktaMAConfigSection
            {
                UserListPageSize = 1,
                GroupListPageSize = 1,
            };
        }

        private static void AssertImportCollectionSucceeded(CapturingCSEntryChangeCollection collection)
        {
            foreach (CSEntryChange entry in collection.Entries)
            {
                Assert.AreEqual(MAImportError.Success, entry.ErrorCodeImport, $"Import entry '{entry.DN}' failed: {entry.ErrorName}");
            }
        }

        private static void AssertImportedTarget(CapturingCSEntryChangeCollection collection, string dn, ObjectModificationType expectedModificationType)
        {
            CSEntryChange entry = collection.Entries.SingleOrDefault(item => string.Equals(item.DN, dn, StringComparison.Ordinal));
            Assert.IsNotNull(entry, $"The full import did not return '{dn}'.");
            Assert.AreEqual(expectedModificationType, entry.ObjectModificationType);
        }

        private static async Task DeleteGroupIfPresent(IGroupApi groupApi, string groupId)
        {
            try
            {
                await groupApi.DeleteGroupAsync(groupId);
            }
            catch (ApiException ex) when (ex.ErrorCode == 404)
            {
            }
        }

        private static async Task DeleteUserIfPresent(IUserApi userApi, IUserLifecycleApi lifecycleApi, string userId)
        {
            try
            {
                User user = await userApi.GetUserAsync(userId);

                if (user.Status == null || !string.Equals(user.Status.Value, "DEPROVISIONED", StringComparison.Ordinal))
                {
                    await lifecycleApi.DeactivateUserAsync(userId);
                }

                await userApi.DeleteUserAsync(userId);
            }
            catch (ApiException ex) when (ex.ErrorCode == 404)
            {
            }
        }
    }
}
