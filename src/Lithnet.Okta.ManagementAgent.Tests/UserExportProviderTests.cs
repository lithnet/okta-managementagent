using Microsoft.MetadirectoryServices;
using Microsoft.MetadirectoryServices.DetachedObjectModel;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Collections.Generic;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class UserExportProviderTests
    {
        [TestMethod]
        public void MultivaluedDeltaRequiresFullUserFetch()
        {
            AttributeChange change = CreateChange("lithnetPocStringArray", AttributeModificationType.Update, AttributeType.String, true);
            Assert.IsTrue(UserExportProvider.RequiresFullUserFetch(new List<AttributeChange> { change }));
        }

        [TestMethod]
        public void ScalarAddDoesNotRequireFullUserFetch()
        {
            AttributeChange change = CreateChange("lithnetPocString", AttributeModificationType.Add, AttributeType.String, false);
            Assert.IsFalse(UserExportProvider.RequiresFullUserFetch(new List<AttributeChange> { change }));
        }

        [TestMethod]
        public void ScalarDeleteRequiresFullUserFetch()
        {
            AttributeChange change = CreateChange("lithnetPocString", AttributeModificationType.Delete, AttributeType.String, false);
            Assert.IsTrue(UserExportProvider.RequiresFullUserFetch(new List<AttributeChange> { change }));
        }

        [TestMethod]
        public void SuspendedChangeRequiresFullUserFetch()
        {
            AttributeChange change = CreateChange("suspended", AttributeModificationType.Update, AttributeType.Boolean, false);
            Assert.IsTrue(UserExportProvider.RequiresFullUserFetch(new List<AttributeChange> { change }));
        }

        [TestMethod]
        public void SingleValuedReferenceRequiresFullUserFetch()
        {
            AttributeChange change = CreateChange("managerId", AttributeModificationType.Update, AttributeType.Reference, false);
            Assert.IsTrue(UserExportProvider.RequiresFullUserFetch(new List<AttributeChange> { change }));
        }

        private static AttributeChange CreateChange(string name, AttributeModificationType modificationType, AttributeType dataType, bool isMultiValued)
        {
            return new AttributeChangeDetached(name, modificationType, new List<ValueChange>(), dataType, isMultiValued, false);
        }
    }
}
