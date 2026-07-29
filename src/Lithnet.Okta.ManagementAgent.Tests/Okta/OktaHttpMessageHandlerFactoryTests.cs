using System;
using System.Net;
using System.Net.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaHttpMessageHandlerFactoryTests
    {
        [TestMethod]
        public void DefaultHandlerUsesSharedTransportDefaults()
        {
            OktaMAConfigSection configuration = new OktaMAConfigSection
            {
                ConnectionLimit = 37,
                HttpDebugEnabled = false,
            };

            using (HttpClientHandler handler = OktaHttpMessageHandlerFactory.Create(configuration, NullLogger.Instance))
            {
                Assert.IsTrue(handler.AllowAutoRedirect);
                Assert.AreEqual(DecompressionMethods.All, handler.AutomaticDecompression);
                Assert.AreEqual(37, handler.MaxConnectionsPerServer);
                Assert.IsFalse(handler.UseCookies);
                Assert.IsTrue(handler.UseProxy);
                Assert.IsNull(handler.ServerCertificateCustomValidationCallback);
            }
        }

        [TestMethod]
        public void DebugHandlerDisablesCertificateValidationAndRedirects()
        {
            OktaMAConfigSection configuration = new OktaMAConfigSection
            {
                ConnectionLimit = 37,
                HttpDebugEnabled = true,
            };

            using (HttpClientHandler handler = OktaHttpMessageHandlerFactory.Create(configuration, NullLogger.Instance))
            {
                Assert.IsFalse(handler.AllowAutoRedirect);
                Assert.IsNotNull(handler.ServerCertificateCustomValidationCallback);
                Assert.IsTrue(handler.ServerCertificateCustomValidationCallback(null, null, null, default));
            }
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(-1)]
        public void InvalidConnectionLimitFailsLoudly(int connectionLimit)
        {
            OktaMAConfigSection configuration = new OktaMAConfigSection
            {
                ConnectionLimit = connectionLimit,
            };

            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                () => OktaHttpMessageHandlerFactory.Create(configuration, NullLogger.Instance));

            StringAssert.Contains(exception.Message, "connection limit");
        }
    }
}
