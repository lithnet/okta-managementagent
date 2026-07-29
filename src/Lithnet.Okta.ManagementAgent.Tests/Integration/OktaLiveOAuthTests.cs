using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Api;
using Okta.Sdk.Client;
using Okta.Sdk.Model;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    [TestCategory("LiveIntegration")]
    public class OktaLiveOAuthTests
    {
        [TestMethod]
        public async Task RawPrivateJwksSupportConcurrentManagementApiReads()
        {
            string orgUrl = GetRequiredEnvironmentVariable("OKTA_TEST_ORG_URL");
            string clientId = GetRequiredEnvironmentVariable("OKTA_TEST_OAUTH_CLIENT_ID");
            string privateJwkFiles = GetRequiredEnvironmentVariable("OKTA_TEST_PRIVATE_JWK_FILES");

            foreach (string privateJwkFile in privateJwkFiles.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                ConnectivityOptions connectivity = new ConnectivityOptions
                {
                    AuthenticationMethod = OktaAuthenticationMethods.OAuthPrivateJsonWebKey,
                    TenantUrl = orgUrl,
                    OAuthClientId = clientId,
                    PrivateJsonWebKeyFile = privateJwkFile.Trim(),
                    HttpClientTimeout = 120,
                };

                await AssertConcurrentManagementApiReads(CreateClientProvider(connectivity));
            }
        }

        [TestMethod]
        public async Task X509CertificatesSupportConcurrentManagementApiReads()
        {
            string orgUrl = GetRequiredEnvironmentVariable("OKTA_TEST_ORG_URL");
            string clientId = GetRequiredEnvironmentVariable("OKTA_TEST_OAUTH_CLIENT_ID");
            string certificateThumbprints = GetRequiredEnvironmentVariable("OKTA_TEST_CERT_THUMBPRINTS");

            foreach (string thumbprint in certificateThumbprints.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                ConnectivityOptions connectivity = new ConnectivityOptions
                {
                    AuthenticationMethod = OktaAuthenticationMethods.OAuthX509Certificate,
                    TenantUrl = orgUrl,
                    OAuthClientId = clientId,
                    CertificateThumbprint = thumbprint.Trim(),
                    HttpClientTimeout = 120,
                };

                await AssertConcurrentManagementApiReads(CreateClientProvider(connectivity));
            }
        }

        [TestMethod]
        public async Task DpopEnabledAppReturnsBoundTokenAndAcceptsGeneratedApiRequest()
        {
            string orgUrl = GetRequiredEnvironmentVariable("OKTA_TEST_ORG_URL");
            string clientId = GetRequiredEnvironmentVariable("OKTA_TEST_OAUTH_CLIENT_ID");
            string privateJwkFile = GetRequiredEnvironmentVariable("OKTA_TEST_PRIVATE_JWK_FILE");
            Uri tokenEndpoint = new Uri(new Uri(orgUrl, UriKind.Absolute), "/oauth2/v1/token");
            IClientAssertionProvider assertionProvider = new JsonWebKeyFileClientAssertionProvider(privateJwkFile);
            Configuration configuration = new Configuration
            {
                OktaDomain = orgUrl,
                AuthorizationMode = AuthorizationMode.PrivateKey,
                ClientId = clientId,
                PrivateKey = assertionProvider.GetPublicJsonWebKeyConfiguration(),
                Scopes = new HashSet<string>(OktaOAuthScopes.Requested, StringComparer.Ordinal),
            };
            ApiClient tokenClient = new ApiClient(new OktaApiClientOptions(configuration, NullOAuthTokenProvider.Instance));
            OktaClientAssertionJwtGenerator assertionGenerator = new OktaClientAssertionJwtGenerator(assertionProvider, tokenEndpoint, clientId);
            OktaDpopProofJwtGenerator dpopGenerator = new OktaDpopProofJwtGenerator(configuration);
            OAuthApi oAuthApi = new OAuthApi(tokenClient, configuration, assertionGenerator, dpopGenerator);

            using (OktaOAuthTokenProvider tokenProvider = new OktaOAuthTokenProvider(configuration, oAuthApi, dpopGenerator, NullLogger.Instance))
            {
                OAuthTokenResponse token = await tokenProvider.GetAccessTokenResponseAsync();
                RequestOptions requestOptions = new RequestOptions();
                await tokenProvider.AddOrUpdateAuthorizationHeader(requestOptions, "/api/v1/users", "GET");

                Assert.AreEqual("DPoP", token.TokenType);
                Assert.IsTrue(token.IsDpopBound);
                Assert.AreEqual("DPoP " + token.AccessToken, requestOptions.HeaderParameters["Authorization"].Single());
                Assert.IsFalse(string.IsNullOrWhiteSpace(requestOptions.HeaderParameters["DPoP"].Single()));
                Assert.AreEqual("isDPoP:true", requestOptions.HeaderParameters["x-okta-user-agent-extended"].Single());

                UserApi userApi = new UserApi(new OktaApiClientOptions(configuration, tokenProvider));
                await foreach (User user in userApi.ListUsers(limit: 1))
                {
                    Assert.IsFalse(string.IsNullOrWhiteSpace(user.Id));
                    return;
                }

                Assert.Fail("The DPoP-authenticated user request returned no users.");
            }
        }

        private static string GetRequiredEnvironmentVariable(string name)
        {
            string value = Environment.GetEnvironmentVariable(name);

            if (string.IsNullOrWhiteSpace(value))
            {
                throw new InvalidOperationException($"Required live-test configuration '{name}' is missing. Configure it or explicitly exclude the LiveIntegration test category.");
            }

            return value;
        }

        private static OktaClientProvider CreateClientProvider(ConnectivityOptions connectivity)
        {
            return new OktaClientProvider(
                NullLogger<OktaClientProvider>.Instance,
                Options.Create(connectivity),
                Options.Create(new OktaMAConfigSection()));
        }

        private static async Task AssertConcurrentManagementApiReads(OktaClientProvider clientProvider)
        {
            using (clientProvider)
            {
                ISchemaApi schemaApi = clientProvider.GetSchemaApi();
                IUserApi userApi = clientProvider.GetUserApi();
                IGroupApi groupApi = clientProvider.GetGroupApi();
                List<Task> reads = new List<Task>();

                for (int i = 0; i < 4; i++)
                {
                    reads.Add(ReadSchema(schemaApi));
                    reads.Add(ReadFirstUser(userApi));
                    reads.Add(ReadFirstGroup(groupApi));
                }

                await Task.WhenAll(reads);
            }
        }

        private static async Task ReadSchema(ISchemaApi schemaApi)
        {
            UserSchema schema = await schemaApi.GetUserSchemaAsync("default");
            Assert.IsNotNull(schema);
        }

        private static async Task ReadFirstUser(IUserApi userApi)
        {
            await foreach (User user in userApi.ListUsers(limit: 1))
            {
                Assert.IsFalse(string.IsNullOrWhiteSpace(user.Id));
                return;
            }
        }

        private static async Task ReadFirstGroup(IGroupApi groupApi)
        {
            await foreach (Group group in groupApi.ListGroups(limit: 1))
            {
                Assert.IsFalse(string.IsNullOrWhiteSpace(group.Id));
                return;
            }
        }
    }
}
