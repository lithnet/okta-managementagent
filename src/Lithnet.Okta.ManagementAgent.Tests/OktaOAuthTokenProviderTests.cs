using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaOAuthTokenProviderTests
    {
        private static readonly Uri TokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");

        [TestMethod]
        public async Task PostsStandardsCompliantClientCredentialsRequest()
        {
            StubHttpMessageHandler handler = CreateSuccessHandler("access-token");
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            OktaOAuthTokenProvider provider = CreateProvider(handler, assertionProvider);

            string token = await provider.GetAccessTokenAsync();
            Dictionary<string, string> form = ParseForm(handler.LastRequestBody);

            Assert.AreEqual("access-token", token);
            Assert.AreEqual(TokenEndpoint, handler.LastRequestUri);
            Assert.AreEqual("client_credentials", form["grant_type"]);
            Assert.AreEqual("okta.users.manage okta.groups.manage okta.schemas.read", form["scope"]);
            Assert.AreEqual("client-id", form["client_id"]);
            Assert.AreEqual("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form["client_assertion_type"]);
            Assert.AreEqual("signed-assertion", form["client_assertion"]);
            Assert.AreEqual(TokenEndpoint, assertionProvider.LastTokenEndpoint);
            Assert.AreEqual("client-id", assertionProvider.LastClientId);
        }

        [TestMethod]
        public async Task CachesTokenAcrossConcurrentRequests()
        {
            StubHttpMessageHandler handler = CreateSuccessHandler("access-token");
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            OktaOAuthTokenProvider provider = CreateProvider(handler, assertionProvider);
            Task<string>[] requests = Enumerable.Range(0, 20).Select(index => provider.GetAccessTokenAsync()).ToArray();

            string[] tokens = await Task.WhenAll(requests);

            Assert.IsTrue(tokens.All(token => token == "access-token"));
            Assert.AreEqual(1, handler.RequestCount);
            Assert.AreEqual(1, assertionProvider.InvocationCount);
        }

        [TestMethod]
        public async Task ForceRenewRequestsNewTokenAndAssertion()
        {
            StubHttpMessageHandler handler = new StubHttpMessageHandler(requestNumber => CreateJsonResponse(HttpStatusCode.OK, $"{{\"access_token\":\"access-token-{requestNumber}\",\"token_type\":\"Bearer\",\"expires_in\":3600}}"));
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            OktaOAuthTokenProvider provider = CreateProvider(handler, assertionProvider);

            string first = await provider.GetAccessTokenAsync();
            string second = await provider.GetAccessTokenAsync(true);

            Assert.AreEqual("access-token-1", first);
            Assert.AreEqual("access-token-2", second);
            Assert.AreEqual(2, handler.RequestCount);
            Assert.AreEqual(2, assertionProvider.InvocationCount);
        }

        [TestMethod]
        public async Task RejectsDpopTokenWithActionableMessage()
        {
            StubHttpMessageHandler handler = new StubHttpMessageHandler(requestNumber => CreateJsonResponse(HttpStatusCode.OK, "{\"access_token\":\"access-token\",\"token_type\":\"DPoP\",\"expires_in\":3600}"));
            OktaOAuthTokenProvider provider = CreateProvider(handler, new CountingClientAssertionProvider());

            InvalidOperationException exception = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenAsync());

            StringAssert.Contains(exception.Message, "Okta SDK v5 cannot use");
            StringAssert.Contains(exception.Message, "Disable DPoP");
        }

        [TestMethod]
        public async Task DoesNotIncludeRawErrorResponseInException()
        {
            StubHttpMessageHandler handler = new StubHttpMessageHandler(requestNumber => new HttpResponseMessage(HttpStatusCode.BadGateway)
            {
                Content = new StringContent("unexpected-secret-marker", Encoding.UTF8, "text/plain"),
            });
            OktaOAuthTokenProvider provider = CreateProvider(handler, new CountingClientAssertionProvider());

            InvalidOperationException exception = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenAsync());

            StringAssert.Contains(exception.Message, "HTTP 502");
            Assert.IsFalse(exception.Message.Contains("unexpected-secret-marker", StringComparison.Ordinal));
            Assert.IsFalse(exception.Message.Contains("signed-assertion", StringComparison.Ordinal));
        }

        [TestMethod]
        public async Task IncludesSanitizedStandardOAuthErrorDetails()
        {
            StubHttpMessageHandler handler = new StubHttpMessageHandler(requestNumber => CreateJsonResponse(HttpStatusCode.BadRequest, "{\"error\":\"invalid_client\",\"error_description\":\"Client authentication failed.\\r\\nCheck the configured key.\"}"));
            OktaOAuthTokenProvider provider = CreateProvider(handler, new CountingClientAssertionProvider());

            InvalidOperationException exception = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenAsync());

            StringAssert.Contains(exception.Message, "invalid_client");
            StringAssert.Contains(exception.Message, "Client authentication failed.  Check the configured key.");
            Assert.IsFalse(exception.Message.Contains('\r'));
            Assert.IsFalse(exception.Message.Contains('\n'));
        }

        private static StubHttpMessageHandler CreateSuccessHandler(string accessToken)
        {
            return new StubHttpMessageHandler(requestNumber => CreateJsonResponse(HttpStatusCode.OK, $"{{\"access_token\":\"{accessToken}\",\"token_type\":\"Bearer\",\"expires_in\":3600}}"));
        }

        private static HttpResponseMessage CreateJsonResponse(HttpStatusCode statusCode, string json)
        {
            return new HttpResponseMessage(statusCode)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
        }

        private static OktaOAuthTokenProvider CreateProvider(StubHttpMessageHandler handler, CountingClientAssertionProvider assertionProvider)
        {
            HttpClient httpClient = new HttpClient(handler);
            return new OktaOAuthTokenProvider(TokenEndpoint, "client-id", new string[] { "okta.users.manage", "okta.groups.manage", "okta.schemas.read" }, assertionProvider, httpClient, NullLogger.Instance);
        }

        private static Dictionary<string, string> ParseForm(string body)
        {
            return body.Split('&')
                .Select(pair => pair.Split(new char[] { '=' }, 2))
                .ToDictionary(
                    pair => Uri.UnescapeDataString(pair[0].Replace("+", " ")),
                    pair => Uri.UnescapeDataString(pair[1].Replace("+", " ")),
                    StringComparer.Ordinal);
        }
    }
}
