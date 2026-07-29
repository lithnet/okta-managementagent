using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Reflection;
using Lithnet.Ecma2Framework;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class ConnectivityOptionsValidationTests
    {
        [TestMethod]
        public void LegacyConfigurationDefaultsToApiTokenAuthentication()
        {
            ConnectivityOptions options = CreateValidOptions();

            List<ValidationResult> results = Validate(options);

            Assert.AreEqual(OktaAuthenticationMethods.ApiToken, options.AuthenticationMethod);
            Assert.AreEqual(0, results.Count);
        }

        [TestMethod]
        public void ApiTokenAuthenticationRequiresApiKey()
        {
            ConnectivityOptions options = CreateValidOptions();
            options.ApiKey = null;

            List<ValidationResult> results = Validate(options);

            Assert.IsTrue(results.Any(result => result.MemberNames.Contains(nameof(ConnectivityOptions.ApiKey))));
        }

        [TestMethod]
        public void X509AuthenticationRequiresClientIdAndThumbprint()
        {
            ConnectivityOptions options = CreateValidOptions();
            options.AuthenticationMethod = OktaAuthenticationMethods.OAuthX509Certificate;
            options.ApiKey = null;

            List<ValidationResult> results = Validate(options);

            Assert.IsTrue(results.Any(result => result.MemberNames.Contains(nameof(ConnectivityOptions.OAuthClientId))));
            Assert.IsTrue(results.Any(result => result.MemberNames.Contains(nameof(ConnectivityOptions.CertificateThumbprint))));
        }

        [TestMethod]
        public void PrivateJwkAuthenticationRequiresClientIdAndPrivateJwkFile()
        {
            ConnectivityOptions options = CreateValidOptions();
            options.AuthenticationMethod = OktaAuthenticationMethods.OAuthPrivateJsonWebKey;
            options.ApiKey = null;

            List<ValidationResult> results = Validate(options);

            Assert.IsTrue(results.Any(result => result.MemberNames.Contains(nameof(ConnectivityOptions.OAuthClientId))));
            Assert.IsTrue(results.Any(result => result.MemberNames.Contains(nameof(ConnectivityOptions.PrivateJsonWebKeyFile))));
        }

        [TestMethod]
        public void PrivateJwkAuthenticationDoesNotRequireApiKey()
        {
            ConnectivityOptions options = CreateValidOptions();
            options.AuthenticationMethod = OktaAuthenticationMethods.OAuthPrivateJsonWebKey;
            options.ApiKey = null;
            options.OAuthClientId = "client-id";
            options.PrivateJsonWebKeyFile = @"C:\ProgramData\Lithnet\Okta Management Agent\private-jwk.json";

            List<ValidationResult> results = Validate(options);

            Assert.AreEqual(0, results.Count);
        }

        [TestMethod]
        public void PrivateJwkFilePathUsesStringParameterInsteadOfFileContentParameter()
        {
            PropertyInfo property = typeof(ConnectivityOptions).GetProperty(nameof(ConnectivityOptions.PrivateJsonWebKeyFile));

            Assert.IsNotNull(property);
            Assert.IsNotNull(property.GetCustomAttribute<StringParameterAttribute>());
            Assert.IsNull(property.GetCustomAttribute<FileParameterAttribute>());
        }

        [TestMethod]
        public void X509AuthenticationDoesNotRequireApiKey()
        {
            ConnectivityOptions options = CreateValidOptions();
            options.AuthenticationMethod = OktaAuthenticationMethods.OAuthX509Certificate;
            options.ApiKey = null;
            options.OAuthClientId = "client-id";
            options.CertificateThumbprint = "00112233445566778899AABBCCDDEEFF00112233";

            List<ValidationResult> results = Validate(options);

            Assert.AreEqual(0, results.Count);
        }

        [TestMethod]
        public void UnsupportedAuthenticationMethodIsRejected()
        {
            ConnectivityOptions options = CreateValidOptions();
            options.AuthenticationMethod = "client_secret_jwt";

            List<ValidationResult> results = Validate(options);

            Assert.IsTrue(results.Any(result => result.MemberNames.Contains(nameof(ConnectivityOptions.AuthenticationMethod))));
        }

        private static ConnectivityOptions CreateValidOptions()
        {
            return new ConnectivityOptions
            {
                ApiKey = "test-api-key",
                LogFile = "test.log",
                LogLevel = "Info",
                TenantUrl = "https://example.okta.com",
            };
        }

        private static List<ValidationResult> Validate(ConnectivityOptions options)
        {
            List<ValidationResult> results = new List<ValidationResult>();
            Validator.TryValidateObject(options, new ValidationContext(options), results, true);
            return results;
        }
    }
}
