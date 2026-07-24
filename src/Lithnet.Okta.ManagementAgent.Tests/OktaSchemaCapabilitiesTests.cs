using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaSchemaCapabilitiesTests
    {
        [TestMethod]
        public void ApiTokenPreservesLegacyFullSchema()
        {
            OktaSchemaCapabilities capabilities = OktaSchemaCapabilities.CreateForApiToken();

            Assert.IsTrue(capabilities.IncludeUsers);
            Assert.IsTrue(capabilities.AllowUserExport);
            Assert.IsTrue(capabilities.IncludeGroups);
            Assert.IsTrue(capabilities.AllowGroupExport);
        }

        [TestMethod]
        public void UserReadGrantCreatesReadOnlyUserSchema()
        {
            OktaSchemaCapabilities capabilities = OktaSchemaCapabilities.CreateForOAuth(new string[]
            {
                OktaOAuthScopes.UsersRead,
                OktaOAuthScopes.SchemasRead,
            });

            Assert.IsTrue(capabilities.IncludeUsers);
            Assert.IsFalse(capabilities.AllowUserExport);
            Assert.IsFalse(capabilities.IncludeGroups);
        }

        [TestMethod]
        public void ManageGrantsImplyReadableWritableObjectTypes()
        {
            OktaSchemaCapabilities capabilities = OktaSchemaCapabilities.CreateForOAuth(new string[]
            {
                OktaOAuthScopes.UsersManage,
                OktaOAuthScopes.GroupsManage,
                OktaOAuthScopes.SchemasRead,
            });

            Assert.IsTrue(capabilities.IncludeUsers);
            Assert.IsTrue(capabilities.AllowUserExport);
            Assert.IsTrue(capabilities.IncludeGroups);
            Assert.IsTrue(capabilities.AllowGroupExport);
        }

        [TestMethod]
        public void MissingSchemaGrantFailsLoudly()
        {
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => OktaSchemaCapabilities.CreateForOAuth(new string[]
            {
                OktaOAuthScopes.UsersRead,
            }));

            StringAssert.Contains(exception.Message, OktaOAuthScopes.SchemasRead);
        }

        [TestMethod]
        public void MissingObjectGrantFailsLoudly()
        {
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => OktaSchemaCapabilities.CreateForOAuth(new string[]
            {
                OktaOAuthScopes.SchemasRead,
            }));

            StringAssert.Contains(exception.Message, "at least one supported object scope");
        }
    }
}
