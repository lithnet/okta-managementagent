using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaMAConfigSectionTests
    {
        [TestMethod]
        public void CertificateValidityPeriodEnforcementIsDisabledByDefault()
        {
            OktaMAConfigSection options = new OktaMAConfigSection();

            Assert.IsFalse(options.EnforceX509CertificateValidityPeriod);
        }
    }
}
