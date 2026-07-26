using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Api;
using Okta.Sdk.Client;
using RestSharp;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaOAuthTokenProviderTests
    {
        private static readonly Uri TokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");

        [TestMethod]
        public async Task AddsFreshDpopProofsToApiRequestsUsingOperationScopedKey()
        {
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse("access-token", "DPoP"));

            using (OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient))
            {
                RequestOptions request = new RequestOptions();
                await provider.AddOrUpdateAuthorizationHeader(request, "/api/v1/users?limit=1", "GET");
                string firstProof = request.HeaderParameters["DPoP"].Single();
                JwtSecurityToken firstJwt = ReadToken(firstProof);
                JsonElement firstJwk = ReadJwtPart(firstProof, 0).GetProperty("jwk");

                await provider.AddOrUpdateAuthorizationHeader(request, "/api/v1/users?limit=2", "GET");
                string secondProof = request.HeaderParameters["DPoP"].Single();
                JwtSecurityToken secondJwt = ReadToken(secondProof);
                JsonElement secondJwk = ReadJwtPart(secondProof, 0).GetProperty("jwk");

                Assert.AreEqual("DPoP access-token", request.HeaderParameters["Authorization"].Single());
                Assert.AreEqual("isDPoP:true", request.HeaderParameters["x-okta-user-agent-extended"].Single());
                Assert.AreEqual("GET", firstJwt.Payload["htm"].ToString());
                Assert.AreEqual("https://example.okta.com/api/v1/users", firstJwt.Payload["htu"].ToString());
                Assert.IsFalse(string.IsNullOrWhiteSpace(firstJwt.Payload["ath"].ToString()));
                Assert.AreNotEqual(firstJwt.Payload["jti"].ToString(), secondJwt.Payload["jti"].ToString());
                Assert.AreEqual(firstJwk.GetProperty("n").GetString(), secondJwk.GetProperty("n").GetString());
                Assert.AreEqual(1, asynchronousClient.PostRequestCount);
            }
        }

        [TestMethod]
        public async Task InvalidTokenResponsesFailLoudlyAndDoNotPoisonSubsequentRequests()
        {
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber =>
            {
                if (requestNumber == 1)
                {
                    return null;
                }

                if (requestNumber == 2)
                {
                    return CreateTokenResponse(null, "Bearer");
                }

                if (requestNumber == 3)
                {
                    return CreateTokenResponse("access-token", "unsupported");
                }

                if (requestNumber == 4)
                {
                    OAuthTokenResponse invalidExpiry = CreateTokenResponse("access-token", "Bearer");
                    invalidExpiry.ExpiresIn = 0;
                    return invalidExpiry;
                }

                return CreateTokenResponse("recovered-token", "Bearer");
            });

            using (OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient))
            {
                InvalidOperationException missingResponse = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenResponseAsync());
                InvalidOperationException missingToken = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenResponseAsync());
                InvalidOperationException unsupportedType = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenResponseAsync());
                InvalidOperationException invalidExpiry = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenResponseAsync());
                OAuthTokenResponse recovered = await provider.GetAccessTokenResponseAsync();

                StringAssert.Contains(missingResponse.Message, "no token response");
                StringAssert.Contains(missingToken.Message, "access_token");
                StringAssert.Contains(unsupportedType.Message, "unsupported token_type");
                StringAssert.Contains(invalidExpiry.Message, "positive expires_in");
                Assert.AreEqual("recovered-token", recovered.AccessToken);
                Assert.AreEqual(5, asynchronousClient.PostRequestCount);
            }
        }

        [TestMethod]
        public async Task TokenRequestFailureIsPropagatedAndNextRequestCanRecover()
        {
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient((requestNumber, cancellationToken) =>
            {
                if (requestNumber == 1)
                {
                    throw new InvalidOperationException("token endpoint failure");
                }

                return Task.FromResult(CreateTokenResponse("recovered-token", "Bearer"));
            });

            using (OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient))
            {
                InvalidOperationException exception = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetAccessTokenResponseAsync());
                OAuthTokenResponse recovered = await provider.GetAccessTokenResponseAsync();

                Assert.AreEqual("token endpoint failure", exception.Message);
                Assert.AreEqual("recovered-token", recovered.AccessToken);
                Assert.AreEqual(2, asynchronousClient.PostRequestCount);
            }
        }

        [TestMethod]
        public async Task DisposalCancelsSharedTokenRequestAndRejectsFurtherUse()
        {
            TaskCompletionSource<bool> requestStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(async (requestNumber, cancellationToken) =>
            {
                requestStarted.TrySetResult(true);
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return CreateTokenResponse("unreachable", "Bearer");
            });
            OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient);
            Task<OAuthTokenResponse> pendingRequest = provider.GetAccessTokenResponseAsync();
            await requestStarted.Task;

            provider.Dispose();

            await Assert.ThrowsExactlyAsync<TaskCanceledException>(async () => await pendingRequest);
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(() => provider.GetAccessTokenResponseAsync());
            Assert.ThrowsExactly<ObjectDisposedException>(() => provider.GetDpopProofJwt());
            Assert.ThrowsExactly<ObjectDisposedException>(() => provider.GetOAuthRetryPolicy());
            provider.Dispose();
        }

        [TestMethod]
        public async Task BearerUnauthorizedResponseRenewsTokenAndUpdatesRetryRequest()
        {
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse($"access-token-{requestNumber}", "Bearer"));

            using (OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient))
            {
                RestRequest request = await CreateAuthorizedRestRequest(provider);
                StubHttpMessageHandler handler = new StubHttpMessageHandler((requestNumber, httpRequest) =>
                    CreateHttpResponse(httpRequest.Headers.Authorization.Parameter == "access-token-1" ? HttpStatusCode.Unauthorized : HttpStatusCode.OK));
                RestResponse response = await ExecuteWithOAuthRetryAsync(provider, handler, request);

                Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
                Assert.AreEqual("Bearer access-token-2", GetRequestHeader(request, "Authorization"));
                Assert.AreEqual(2, asynchronousClient.PostRequestCount);
                Assert.AreEqual(2, handler.RequestCount);
            }
        }

        [TestMethod]
        public async Task ConcurrentUnauthorizedResponsesCauseSingleTokenRenewal()
        {
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse($"access-token-{requestNumber}", "Bearer"));

            using (OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient))
            {
                await provider.GetAccessTokenResponseAsync();
                StubHttpMessageHandler handler = new StubHttpMessageHandler((requestNumber, httpRequest) =>
                    CreateHttpResponse(httpRequest.Headers.Authorization.Parameter == "access-token-1" ? HttpStatusCode.Unauthorized : HttpStatusCode.OK));
                RestRequest[] requests = await Task.WhenAll(Enumerable.Range(0, 20)
                    .Select(index => CreateAuthorizedRestRequest(provider)));
                Task<RestResponse>[] executions = requests
                    .Select(async request =>
                    {
                        RestResponse response = await ExecuteWithOAuthRetryAsync(provider, handler, request);
                        Assert.AreEqual("Bearer access-token-2", GetRequestHeader(request, "Authorization"));
                        return response;
                    })
                    .ToArray();

                RestResponse[] responses = await Task.WhenAll(executions);

                Assert.IsTrue(responses.All(response => response.StatusCode == HttpStatusCode.OK));
                Assert.AreEqual(2, asynchronousClient.PostRequestCount);
                Assert.AreEqual(40, handler.RequestCount);
            }
        }

        [TestMethod]
        public async Task DpopNonceChallengeReusesTokenAndCreatesNonceBoundRetryProof()
        {
            StubAsynchronousClient asynchronousClient = new StubAsynchronousClient(requestNumber => CreateTokenResponse("access-token", "DPoP"));

            using (OktaOAuthTokenProvider provider = CreateProvider(asynchronousClient))
            {
                RestRequest request = await CreateAuthorizedRestRequest(provider);
                string initialProof = GetRequestHeader(request, "DPoP");
                JsonElement initialJwk = ReadJwtPart(initialProof, 0).GetProperty("jwk");
                StubHttpMessageHandler handler = new StubHttpMessageHandler((requestNumber, httpRequest) =>
                    CreateHttpResponse(requestNumber == 1 ? HttpStatusCode.Unauthorized : HttpStatusCode.OK, requestNumber == 1 ? "server-nonce" : null));
                RestResponse response = await ExecuteWithOAuthRetryAsync(provider, handler, request);
                string retryProof = GetRequestHeader(request, "DPoP");
                JwtSecurityToken retryJwt = ReadToken(retryProof);
                JsonElement retryJwk = ReadJwtPart(retryProof, 0).GetProperty("jwk");

                Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
                Assert.AreEqual("DPoP access-token", GetRequestHeader(request, "Authorization"));
                Assert.AreEqual("server-nonce", retryJwt.Payload["nonce"].ToString());
                Assert.AreEqual(initialJwk.GetProperty("n").GetString(), retryJwk.GetProperty("n").GetString());
                Assert.AreNotEqual(initialProof, retryProof);
                Assert.AreEqual(1, asynchronousClient.PostRequestCount);
                Assert.AreEqual(2, handler.RequestCount);
            }
        }

        private static OktaOAuthTokenProvider CreateProvider(StubAsynchronousClient asynchronousClient)
        {
            Configuration configuration = CreateConfiguration();
            CountingClientAssertionProvider assertionProvider = new CountingClientAssertionProvider();
            OktaClientAssertionJwtGenerator assertionGenerator = new OktaClientAssertionJwtGenerator(assertionProvider, TokenEndpoint, "client-id");
            OktaDpopProofJwtGenerator dpopGenerator = new OktaDpopProofJwtGenerator(configuration);
            OAuthApi oAuthApi = new OAuthApi(asynchronousClient, configuration, assertionGenerator, dpopGenerator);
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
                Scopes = new HashSet<string>(new string[] { "okta.users.manage" }, StringComparer.Ordinal),
            };
        }

        private static OAuthTokenResponse CreateTokenResponse(string accessToken, string tokenType)
        {
            return new OAuthTokenResponse
            {
                AccessToken = accessToken,
                TokenType = tokenType,
                ExpiresIn = 3600,
            };
        }

        private static async Task<RestRequest> CreateAuthorizedRestRequest(OktaOAuthTokenProvider provider)
        {
            RequestOptions requestOptions = new RequestOptions();
            await provider.AddOrUpdateAuthorizationHeader(requestOptions, "/api/v1/users", "GET");
            RestRequest request = new RestRequest("/api/v1/users", Method.Get);

            foreach (KeyValuePair<string, IList<string>> header in requestOptions.HeaderParameters)
            {
                foreach (string value in header.Value)
                {
                    request.AddHeader(header.Key, value);
                }
            }

            return request;
        }

        private static async Task<RestResponse> ExecuteWithOAuthRetryAsync(OktaOAuthTokenProvider provider, StubHttpMessageHandler handler, RestRequest request)
        {
            RestClientOptions options = new RestClientOptions("https://example.okta.com")
            {
                ConfigureMessageHandler = existingHandler => handler,
            };

            using (RestClient client = new RestClient(options))
            {
                return await provider.GetOAuthRetryPolicy((outcome, retryCount, context) =>
                {
                    DefaultOAuthTokenProvider.AddOrUpdateAuthorizationHeader(context, request);
                    return Task.CompletedTask;
                }).ExecuteAsync(() => client.ExecuteAsync(request));
            }
        }

        private static HttpResponseMessage CreateHttpResponse(HttpStatusCode statusCode, string dpopNonce = null)
        {
            HttpResponseMessage response = new HttpResponseMessage(statusCode)
            {
                Content = new StringContent("{}"),
            };

            if (!string.IsNullOrWhiteSpace(dpopNonce))
            {
                response.Headers.TryAddWithoutValidation("DPoP-Nonce", dpopNonce);
            }

            return response;
        }

        private static string GetRequestHeader(RestRequest request, string name)
        {
            Parameter header = request.Parameters.Single(parameter => string.Equals(parameter.Name, name, StringComparison.OrdinalIgnoreCase));
            return header.Value.ToString();
        }

        private static JwtSecurityToken ReadToken(string proof)
        {
            return new JwtSecurityTokenHandler().ReadJwtToken(proof);
        }

        private static JsonElement ReadJwtPart(string jwt, int partIndex)
        {
            string[] parts = jwt.Split('.');
            byte[] json = Base64UrlEncoder.DecodeBytes(parts[partIndex]);

            using (JsonDocument document = JsonDocument.Parse(json))
            {
                return document.RootElement.Clone();
            }
        }
    }
}
