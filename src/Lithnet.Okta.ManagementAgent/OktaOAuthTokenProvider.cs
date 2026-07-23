using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Okta.Sdk.Internal;

namespace Lithnet.Okta.ManagementAgent
{
    internal class OktaOAuthTokenProvider : IOAuthTokenProvider
    {
        private const string ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        private static readonly TimeSpan RefreshBuffer = TimeSpan.FromMinutes(1);
        private readonly Uri tokenEndpoint;
        private readonly string clientId;
        private readonly IReadOnlyList<string> scopes;
        private readonly IClientAssertionProvider assertionProvider;
        private readonly HttpClient httpClient;
        private readonly ILogger logger;
        private readonly SemaphoreSlim renewalLock = new SemaphoreSlim(1, 1);
        private string accessToken;
        private DateTimeOffset accessTokenExpiresAtUtc;

        public OktaOAuthTokenProvider(Uri tokenEndpoint, string clientId, IReadOnlyList<string> scopes, IClientAssertionProvider assertionProvider, HttpClient httpClient, ILogger logger)
        {
            if (tokenEndpoint == null)
            {
                throw new ArgumentNullException(nameof(tokenEndpoint));
            }

            if (!tokenEndpoint.IsAbsoluteUri || tokenEndpoint.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException("The OAuth token endpoint must be an absolute HTTPS URI.", nameof(tokenEndpoint));
            }

            if (string.IsNullOrWhiteSpace(clientId))
            {
                throw new ArgumentException("An OAuth client ID is required.", nameof(clientId));
            }

            if (scopes == null || scopes.Count == 0 || scopes.Any(string.IsNullOrWhiteSpace))
            {
                throw new ArgumentException("At least one non-empty OAuth scope is required.", nameof(scopes));
            }

            this.tokenEndpoint = tokenEndpoint;
            this.clientId = clientId;
            this.scopes = scopes;
            this.assertionProvider = assertionProvider ?? throw new ArgumentNullException(nameof(assertionProvider));
            this.httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            this.logger = logger ?? throw new ArgumentNullException(nameof(logger));
        }

        public async Task<string> GetAccessTokenAsync(bool forceRenew = false)
        {
            if (!forceRenew && this.HasUsableCachedToken())
            {
                return this.accessToken;
            }

            await this.renewalLock.WaitAsync().ConfigureAwait(false);

            try
            {
                if (!forceRenew && this.HasUsableCachedToken())
                {
                    return this.accessToken;
                }

                string clientAssertion = this.assertionProvider.CreateClientAssertion(this.tokenEndpoint, this.clientId);
                Dictionary<string, string> fields = new Dictionary<string, string>
                {
                    { "grant_type", "client_credentials" },
                    { "scope", string.Join(" ", this.scopes) },
                    { "client_id", this.clientId },
                    { "client_assertion_type", ClientAssertionType },
                    { "client_assertion", clientAssertion },
                };

                using (HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, this.tokenEndpoint))
                {
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                    request.Content = new FormUrlEncodedContent(fields);

                    HttpResponseMessage response;

                    try
                    {
                        response = await this.httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
                    }
                    catch (HttpRequestException ex)
                    {
                        throw new InvalidOperationException($"The OAuth token request to '{this.tokenEndpoint}' failed before a response was received.", ex);
                    }

                    using (response)
                    {
                        string responseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);

                        if (!response.IsSuccessStatusCode)
                        {
                            throw this.CreateTokenEndpointException(response, responseBody);
                        }

                        OAuthTokenResponse tokenResponse;

                        try
                        {
                            tokenResponse = JsonSerializer.Deserialize<OAuthTokenResponse>(responseBody);
                        }
                        catch (JsonException ex)
                        {
                            throw new InvalidOperationException($"The OAuth token endpoint returned HTTP {(int)response.StatusCode}, but its response was not valid JSON.", ex);
                        }

                        this.ValidateTokenResponse(tokenResponse);
                        this.accessToken = tokenResponse.AccessToken;
                        this.accessTokenExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(tokenResponse.ExpiresIn);
                        this.logger.LogInformation("Obtained an OAuth access token from {TokenEndpoint}; it expires at {ExpirationTimeUtc}", this.tokenEndpoint, this.accessTokenExpiresAtUtc);
                        return this.accessToken;
                    }
                }
            }
            finally
            {
                this.renewalLock.Release();
            }
        }

        private bool HasUsableCachedToken()
        {
            return !string.IsNullOrEmpty(this.accessToken) && DateTimeOffset.UtcNow < this.accessTokenExpiresAtUtc.Subtract(RefreshBuffer);
        }

        private void ValidateTokenResponse(OAuthTokenResponse tokenResponse)
        {
            if (tokenResponse == null)
            {
                throw new InvalidOperationException("The OAuth token endpoint returned an empty JSON response.");
            }

            if (string.IsNullOrWhiteSpace(tokenResponse.AccessToken))
            {
                throw new InvalidOperationException("The OAuth token endpoint response did not contain an access_token.");
            }

            if (string.Equals(tokenResponse.TokenType, "DPoP", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The OAuth token endpoint issued a DPoP-bound token, which Okta SDK v5 cannot use. Disable DPoP for this service application.");
            }

            if (!string.Equals(tokenResponse.TokenType, "Bearer", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"The OAuth token endpoint returned unsupported token_type '{tokenResponse.TokenType ?? "(missing)"}'. Expected 'Bearer'.");
            }

            if (tokenResponse.ExpiresIn <= 0)
            {
                throw new InvalidOperationException("The OAuth token endpoint response did not contain a positive expires_in value.");
            }
        }

        private InvalidOperationException CreateTokenEndpointException(HttpResponseMessage response, string responseBody)
        {
            string errorCode = null;
            string errorDescription = null;

            if (!string.IsNullOrWhiteSpace(responseBody))
            {
                try
                {
                    OAuthErrorResponse errorResponse = JsonSerializer.Deserialize<OAuthErrorResponse>(responseBody);

                    if (errorResponse != null)
                    {
                        errorCode = SanitizeErrorValue(errorResponse.Error);
                        errorDescription = SanitizeErrorValue(errorResponse.ErrorDescription);
                    }
                }
                catch (JsonException)
                {
                }
            }

            string message = $"The OAuth token endpoint returned HTTP {(int)response.StatusCode} ({response.ReasonPhrase}).";

            if (!string.IsNullOrEmpty(errorCode))
            {
                message += $" Error: {errorCode}.";
            }

            if (!string.IsNullOrEmpty(errorDescription))
            {
                message += $" Description: {errorDescription}.";
            }

            return new InvalidOperationException(message);
        }

        private static string SanitizeErrorValue(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            string sanitized = value.Replace('\r', ' ').Replace('\n', ' ').Trim();

            if (sanitized.Length > 512)
            {
                sanitized = sanitized.Substring(0, 512);
            }

            return sanitized;
        }
    }
}
