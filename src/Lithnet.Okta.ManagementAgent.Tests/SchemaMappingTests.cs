using Microsoft.MetadirectoryServices;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json.Linq;
using System;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class SchemaMappingTests
    {
        [TestMethod]
        [DataRow("READ_WRITE", AttributeOperation.ImportExport)]
        [DataRow("READ_ONLY", AttributeOperation.ImportOnly)]
        [DataRow("WRITE_ONLY", AttributeOperation.ExportOnly)]
        [DataRow("IMMUTABLE", AttributeOperation.ImportOnly)]
        [DataRow("READ", AttributeOperation.ImportOnly)]
        [DataRow("WRITE", AttributeOperation.ExportOnly)]
        public void MutabilityMapsToExpectedOperation(string mutability, AttributeOperation expected)
        {
            Assert.AreEqual(expected, SchemaProvider.GetAttributeOperationFromMutability(mutability));
        }

        [TestMethod]
        public void UnsupportedMutabilityFailsLoudly()
        {
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => SchemaProvider.GetAttributeOperationFromMutability("UNKNOWN"));
            StringAssert.Contains(exception.Message, "UNKNOWN");
        }

        [TestMethod]
        [DataRow("string", AttributeType.String)]
        [DataRow("number", AttributeType.String)]
        [DataRow("integer", AttributeType.Integer)]
        [DataRow("boolean", AttributeType.Boolean)]
        public void SingleValuedTypesMapToExpectedMimTypes(string oktaType, AttributeType expected)
        {
            JObject definition = JObject.Parse($"{{\"type\":\"{oktaType}\"}}");
            Assert.AreEqual(expected, SchemaProvider.GetTypeForAttribute(definition, false));
        }

        [TestMethod]
        public void StringArrayMapsToMultiValuedString()
        {
            JObject definition = JObject.Parse("{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"mutability\":\"READ_WRITE\"}");
            SchemaAttribute attribute = SchemaProvider.CreateSchemaAttribute("lithnetPocStringArray", definition);

            Assert.AreEqual(AttributeType.String, attribute.DataType);
            Assert.AreEqual(AttributeOperation.ImportExport, attribute.AllowedAttributeOperation);
            Assert.IsTrue(attribute.IsMultiValued);
        }

        [TestMethod]
        public void ManagerIdMapsToReference()
        {
            JObject definition = JObject.Parse("{\"type\":\"string\",\"mutability\":\"READ_WRITE\"}");
            SchemaAttribute attribute = SchemaProvider.CreateSchemaAttribute("managerId", definition);

            Assert.AreEqual(AttributeType.Reference, attribute.DataType);
            Assert.IsFalse(attribute.IsMultiValued);
        }

        [TestMethod]
        public void UnsupportedTypeFailsLoudly()
        {
            JObject definition = JObject.Parse("{\"type\":\"object\"}");
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => SchemaProvider.GetTypeForAttribute(definition, false));
            StringAssert.Contains(exception.Message, "object");
        }

        [TestMethod]
        public void ArrayWithoutItemsFailsLoudly()
        {
            JObject definition = JObject.Parse("{\"type\":\"array\"}");
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => SchemaProvider.GetTypeForAttribute(definition, true));
            StringAssert.Contains(exception.Message, "items object");
        }
    }
}
