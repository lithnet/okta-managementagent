using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaSigningAlgorithmsTests
    {
        [TestMethod]
        [DataRow("1.2.840.10045.3.1.7", OktaSigningAlgorithms.P256)]
        [DataRow("nistP256", OktaSigningAlgorithms.P256)]
        [DataRow("1.3.132.0.34", OktaSigningAlgorithms.P384)]
        [DataRow("nistP384", OktaSigningAlgorithms.P384)]
        [DataRow("1.3.132.0.35", OktaSigningAlgorithms.P521)]
        [DataRow("nistP521", OktaSigningAlgorithms.P521)]
        public void MapsSupportedEcCurveIdentifiers(string identifier, string expectedCurve)
        {
            bool result = OktaSigningAlgorithms.TryGetJwkCurveName(identifier, out string curve);

            Assert.IsTrue(result);
            Assert.AreEqual(expectedCurve, curve);
        }

        [TestMethod]
        public void RejectsUnsupportedEcCurveIdentifier()
        {
            bool result = OktaSigningAlgorithms.TryGetJwkCurveName("unsupported", out string curve);

            Assert.IsFalse(result);
            Assert.IsNull(curve);
        }
    }
}
