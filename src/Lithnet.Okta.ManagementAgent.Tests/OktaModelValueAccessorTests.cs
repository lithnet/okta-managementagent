using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json;
using Okta.Sdk.Model;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaModelValueAccessorTests
    {
        [TestMethod]
        public void DateTimeOffsetUsesLegacyOktaUtcWireFormat()
        {
            const string expected = "2026-07-23T11:48:18.123Z";
            User user = JsonConvert.DeserializeObject<User>($"{{\"created\":\"{expected}\"}}");

            object actual = OktaModelValueAccessor.GetUserValue(user, "created");

            Assert.AreEqual(expected, actual);
        }
    }
}
