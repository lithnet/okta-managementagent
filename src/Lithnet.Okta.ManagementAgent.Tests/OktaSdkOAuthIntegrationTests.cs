using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Api;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaSdkOAuthIntegrationTests
    {
        private static readonly Uri TokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");

        [TestMethod]
        public void ClientAssertionGeneratorDelegatesWithConfiguredContext()
        {
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            OktaClientAssertionJwtGenerator generator = new OktaClientAssertionJwtGenerator(assertionProvider, TokenEndpoint, "client-id");

            string assertion = generator.GenerateJwt();

            Assert.AreEqual("signed-assertion", assertion);
            Assert.AreEqual(TokenEndpoint, assertionProvider.LastTokenEndpoint);
            Assert.AreEqual("client-id", assertionProvider.LastClientId);
            Assert.AreEqual(1, assertionProvider.InvocationCount);
        }

        [TestMethod]
        public async Task OAuthApiPostsStandardsCompliantClientCredentialsRequest()
        {
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse("access-token"));
            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, assertionProvider))
            {

                OAuthTokenResponse response = await tokenProvider.GetAccessTokenResponseAsync();
                RequestOptions request = asynchronousClient.LastRequestOptions;

                Assert.AreEqual("access-token", response.AccessToken);
                Assert.AreEqual("/oauth2/v1/token", asynchronousClient.LastPath);
                Assert.AreEqual("client_credentials", request.FormParameters["grant_type"]);
                Assert.AreEqual("okta.users.manage okta.groups.manage okta.schemas.read", request.FormParameters["scope"]);
                Assert.AreEqual("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", request.FormParameters["client_assertion_type"]);
                Assert.AreEqual("signed-assertion", request.FormParameters["client_assertion"]);
                Assert.IsTrue(request.HeaderParameters.ContainsKey("DPoP"));
                Assert.AreEqual(1, assertionProvider.InvocationCount);
            }
        }

        [TestMethod]
        public async Task CustomProviderCachesTokenAcrossSequentialRequests()
        {
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse($"access-token-{requestNumber}"));
            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, assertionProvider))
            {

                OAuthTokenResponse first = await tokenProvider.GetAccessTokenResponseAsync();
                OAuthTokenResponse second = await tokenProvider.GetAccessTokenResponseAsync();

                Assert.AreSame(first, second);
                Assert.AreEqual("access-token-1", second.AccessToken);
                Assert.AreEqual(1, asynchronousClient.PostRequestCount);
                Assert.AreEqual(1, assertionProvider.InvocationCount);
            }
        }

        [TestMethod]
        public async Task ForceRenewRequestsNewTokenAndAssertion()
        {
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse($"access-token-{requestNumber}"));
            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, assertionProvider))
            {

                OAuthTokenResponse first = await tokenProvider.GetAccessTokenResponseAsync();
                OAuthTokenResponse second = await tokenProvider.GetAccessTokenResponseAsync(true);

                Assert.AreEqual("access-token-1", first.AccessToken);
                Assert.AreEqual("access-token-2", second.AccessToken);
                Assert.AreEqual(2, asynchronousClient.PostRequestCount);
                Assert.AreEqual(2, assertionProvider.InvocationCount);
            }
        }

        [TestMethod]
        public async Task AddsAuthorizationToEachConcurrentRequestWithoutSharedHeaders()
        {
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse("access-token"));
            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, assertionProvider))
            {
                await tokenProvider.GetAccessTokenResponseAsync();

                RequestOptions[] requests = Enumerable.Range(0, 50).Select(index => new RequestOptions()).ToArray();
                Task[] additions = requests.Select(request => tokenProvider.AddOrUpdateAuthorizationHeader(request, "/api/v1/users", "GET")).ToArray();
                await Task.WhenAll(additions);

                foreach (RequestOptions request in requests)
                {
                    Assert.AreEqual(1, request.HeaderParameters["Authorization"].Count);
                    Assert.AreEqual("Bearer access-token", request.HeaderParameters["Authorization"][0]);
                }

                Assert.AreEqual(1, asynchronousClient.PostRequestCount);
                Assert.AreEqual(1, assertionProvider.InvocationCount);
            }
        }

        [TestMethod]
        public async Task CoalescesConcurrentColdTokenRequests()
        {
            TaskCompletionSource<bool> requestStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource<bool> releaseRequest = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(async (requestNumber, cancellationToken) =>
            {
                requestStarted.TrySetResult(true);
                await releaseRequest.Task.WaitAsync(cancellationToken);
                return CreateTokenResponse("access-token");
            });
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();

            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, assertionProvider))
            {
                Task<OAuthTokenResponse>[] requests = Enumerable.Range(0, 50)
                    .Select(index => tokenProvider.GetAccessTokenResponseAsync())
                    .ToArray();

                await requestStarted.Task;
                await Task.Delay(100);
                Assert.AreEqual(1, asynchronousClient.PostRequestCount);

                releaseRequest.TrySetResult(true);
                OAuthTokenResponse[] responses = await Task.WhenAll(requests);

                Assert.IsTrue(responses.All(response => response.AccessToken == "access-token"));
                Assert.AreEqual(1, asynchronousClient.PostRequestCount);
                Assert.AreEqual(1, assertionProvider.InvocationCount);
            }
        }

        [TestMethod]
        public async Task CallerCancellationDoesNotCancelSharedTokenRequest()
        {
            TaskCompletionSource<bool> requestStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource<bool> releaseRequest = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(async (requestNumber, cancellationToken) =>
            {
                requestStarted.TrySetResult(true);
                await releaseRequest.Task.WaitAsync(cancellationToken);
                return CreateTokenResponse("access-token");
            });

            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, new CountingClientAssertionProvider()))
            using (CancellationTokenSource callerCancellation = new CancellationTokenSource())
            {
                Task<OAuthTokenResponse> cancelledRequest = tokenProvider.GetAccessTokenResponseAsync(cancellationToken: callerCancellation.Token);
                Task<OAuthTokenResponse> successfulRequest = tokenProvider.GetAccessTokenResponseAsync();
                await requestStarted.Task;
                callerCancellation.Cancel();

                await Assert.ThrowsExactlyAsync<OperationCanceledException>(async () => await cancelledRequest);
                releaseRequest.TrySetResult(true);
                OAuthTokenResponse response = await successfulRequest;

                Assert.AreEqual("access-token", response.AccessToken);
                Assert.AreEqual(1, asynchronousClient.PostRequestCount);
            }
        }

        [TestMethod]
        public async Task OAuthApiRetriesTokenEndpointNonceChallengeWithSameDpopKey()
        {
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber =>
            {
                if (requestNumber == 1)
                {
                    Multimap<string, string> headers = new Multimap<string, string>(StringComparer.OrdinalIgnoreCase);
                    headers.Add("DPoP-Nonce", "token-endpoint-nonce");
                    OAuthTokenResponse error = new OAuthTokenResponse
                    {
                        Error = "use_dpop_nonce",
                    };
                    return new ApiResponse<OAuthTokenResponse>(HttpStatusCode.BadRequest, headers, error);
                }

                return new ApiResponse<OAuthTokenResponse>(HttpStatusCode.OK, null, CreateTokenResponse("access-token"));
            });

            using (OktaOAuthTokenProvider tokenProvider = CreateTokenProvider(asynchronousClient, assertionProvider))
            {
                OAuthTokenResponse response = await tokenProvider.GetAccessTokenResponseAsync();
                string[] proofs = asynchronousClient.DpopProofJwts;
                JwtSecurityToken firstProof = new JwtSecurityTokenHandler().ReadJwtToken(proofs[0]);
                JwtSecurityToken secondProof = new JwtSecurityTokenHandler().ReadJwtToken(proofs[1]);
                JsonElement firstJwk = ReadJwtPart(proofs[0], 0).GetProperty("jwk");
                JsonElement secondJwk = ReadJwtPart(proofs[1], 0).GetProperty("jwk");

                Assert.AreEqual("access-token", response.AccessToken);
                Assert.AreEqual(2, asynchronousClient.PostRequestCount);
                Assert.AreEqual(2, assertionProvider.InvocationCount);
                Assert.AreEqual(2, proofs.Length);
                Assert.IsFalse(firstProof.Payload.ContainsKey("nonce"));
                Assert.AreEqual("token-endpoint-nonce", secondProof.Payload["nonce"].ToString());
                Assert.AreNotEqual(firstProof.Payload["jti"].ToString(), secondProof.Payload["jti"].ToString());
                Assert.AreEqual(firstJwk.GetProperty("n").GetString(), secondJwk.GetProperty("n").GetString());
            }
        }

        [TestMethod]
        public void PrivateKeyModeAcceptsCustomSignerMarkerWithoutExportableKeyMaterial()
        {
            Configuration configuration = CreateConfiguration();

            Configuration.Validate(configuration);
        }

        [TestMethod]
        public void GeneratedApiPreservesPopulatedExternalSignerDescriptor()
        {
            Configuration configuration = CreateConfiguration();

            UserApi userApi = new UserApi(new OktaApiClientOptions(configuration, NullOAuthTokenProvider.Instance));

            Assert.IsNotNull(userApi.Configuration.PrivateKey);
            Assert.AreEqual("test-key", userApi.Configuration.PrivateKey.Kid);
            Assert.AreEqual("RSA", userApi.Configuration.PrivateKey.Kty);
            Assert.AreEqual("test-modulus", userApi.Configuration.PrivateKey.N);
            Assert.AreEqual("AQAB", userApi.Configuration.PrivateKey.E);
            Assert.IsNull(userApi.Configuration.PrivateKey.D);
        }

        private static OktaOAuthTokenProvider CreateTokenProvider(StubAsynchronousClient asynchronousClient, CountingClientAssertionProvider assertionProvider)
        {
            Configuration configuration = CreateConfiguration();
            OktaClientAssertionJwtGenerator generator = new OktaClientAssertionJwtGenerator(assertionProvider, TokenEndpoint, "client-id");
            OktaDpopProofJwtGenerator dpopGenerator = new OktaDpopProofJwtGenerator(configuration);
            OAuthApi oAuthApi = new OAuthApi(asynchronousClient, configuration, generator, dpopGenerator);
            return new OktaOAuthTokenProvider(configuration, oAuthApi, dpopGenerator, NullLogger.Instance);
        }

        private static Configuration CreateConfiguration()
        {
            return new Configuration
            {
                OktaDomain = "https://example.okta.com",
                AuthorizationMode = AuthorizationMode.PrivateKey,
                ClientId = "client-id",
                PrivateKey = new CountingClientAssertionProvider().GetPublicJsonWebKeyConfiguration(),
                Scopes = new HashSet<string>(new string[] { "okta.users.manage", "okta.groups.manage", "okta.schemas.read" }, StringComparer.Ordinal),
            };
        }

        private static OAuthTokenResponse CreateTokenResponse(string accessToken)
        {
            return new OAuthTokenResponse
            {
                AccessToken = accessToken,
                TokenType = "Bearer",
                ExpiresIn = 3600,
            };
        }

        private static JsonElement ReadJwtPart(string jwt, int partIndex)
        {
            string[] parts = jwt.Split('.');
            byte[] json = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(parts[partIndex]);

            using (JsonDocument document = JsonDocument.Parse(json))
            {
                return document.RootElement.Clone();
            }
        }
    }
}
