using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Okta.Sdk.Api;
using Okta.Sdk.Client;
using Polly;
using RestSharp;

namespace Lithnet.Okta.ManagementAgent
{
    internal sealed class OktaOAuthTokenProvider : IOAuthTokenProvider, IDisposable
    {
        private const string AccessTokenContextKey = "access_token";
        private const string DpopJwtContextKey = "dpop_jwt";
        private const string DpopNonceHeaderName = "DPoP-Nonce";
        private const string TokenTypeContextKey = "token_type";
        private static readonly TimeSpan MaximumRefreshBuffer = TimeSpan.FromMinutes(1);
        private readonly IReadableConfiguration configuration;
        private readonly OktaDpopProofJwtGenerator dpopProofJwtGenerator;
        private readonly CancellationTokenSource lifetimeCancellation = new CancellationTokenSource();
        private readonly CancellationToken lifetimeToken;
        private readonly ILogger logger;
        private readonly IOAuthApi oAuthApi;
        private readonly object tokenLock = new object();
        private OAuthTokenResponse cachedToken;
        private DateTimeOffset cachedTokenUsableUntilUtc;
        private bool disposed;
        private Task<OAuthTokenResponse> tokenRequest;

        public OktaOAuthTokenProvider(IReadableConfiguration configuration, IOAuthApi oAuthApi, OktaDpopProofJwtGenerator dpopProofJwtGenerator, ILogger logger)
        {
            this.configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
            this.oAuthApi = oAuthApi ?? throw new ArgumentNullException(nameof(oAuthApi));
            this.dpopProofJwtGenerator = dpopProofJwtGenerator ?? throw new ArgumentNullException(nameof(dpopProofJwtGenerator));
            this.logger = logger ?? throw new ArgumentNullException(nameof(logger));
            this.lifetimeToken = this.lifetimeCancellation.Token;
        }

        public Task<OAuthTokenResponse> GetAccessTokenResponseAsync(bool forceRenew = false, CancellationToken cancellationToken = default)
        {
            return this.GetAccessTokenResponseAsync(forceRenew, null, cancellationToken);
        }

        public AsyncPolicy<RestResponse> GetOAuthRetryPolicy(Func<DelegateResult<RestResponse>, int, Context, Task> onRetryAsyncFunc = null)
        {
            this.ThrowIfDisposed();

            return Policy
                .Handle<ApiException>(exception => exception.ErrorCode == 401)
                .OrResult<RestResponse>(response => (int)response.StatusCode == 401)
                .RetryAsync(2, async (outcome, retryCount, context) =>
                    await this.OnOAuthRetryAsync(outcome, retryCount, context, onRetryAsyncFunc).ConfigureAwait(false));
        }

        public async Task AddOrUpdateAuthorizationHeader(RequestOptions requestOptions, string requestUri, string httpMethod, CancellationToken cancellationToken = default)
        {
            if (requestOptions == null)
            {
                throw new ArgumentNullException(nameof(requestOptions));
            }

            OAuthTokenResponse token = await this.GetAccessTokenResponseAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            RemoveHeader(requestOptions, "Authorization");
            RemoveHeader(requestOptions, "DPoP");
            RemoveHeader(requestOptions, "x-okta-user-agent-extended");
            requestOptions.HeaderParameters.Add("Authorization", $"{token.TokenType} {token.AccessToken}");

            if (token.IsDpopBound)
            {
                Uri absoluteUri = this.CreateAbsoluteRequestUri(requestUri);
                string dpopProof = this.GetDpopProofJwt(httpMethod: httpMethod, uri: absoluteUri.AbsoluteUri, accessToken: token.AccessToken);
                requestOptions.HeaderParameters.Add("DPoP", dpopProof);
                requestOptions.HeaderParameters.Add("x-okta-user-agent-extended", "isDPoP:true");
            }
        }

        public string GetDpopProofJwt(string nonce = null, string httpMethod = null, string uri = null, string accessToken = null)
        {
            this.ThrowIfDisposed();
            return this.dpopProofJwtGenerator.GenerateJwt(nonce, httpMethod, uri, accessToken);
        }

        public void Dispose()
        {
            lock (this.tokenLock)
            {
                if (this.disposed)
                {
                    return;
                }

                this.disposed = true;
                this.cachedToken = null;
                this.cachedTokenUsableUntilUtc = default;
            }

            try
            {
                this.lifetimeCancellation.Cancel();
            }
            finally
            {
                this.dpopProofJwtGenerator.Dispose();
                this.lifetimeCancellation.Dispose();
            }
        }

        private async Task<OAuthTokenResponse> GetAccessTokenResponseAsync(bool forceRenew, string rejectedAccessToken, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TaskCompletionSource<OAuthTokenResponse> requestCompletion = null;
            Task<OAuthTokenResponse> requestTask;

            lock (this.tokenLock)
            {
                this.ThrowIfDisposed();

                if (this.tokenRequest != null)
                {
                    requestTask = this.tokenRequest;
                }
                else if (this.CanUseCachedToken(forceRenew, rejectedAccessToken))
                {
                    return this.cachedToken;
                }
                else
                {
                    requestCompletion = new TaskCompletionSource<OAuthTokenResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
                    this.tokenRequest = requestCompletion.Task;
                    requestTask = this.tokenRequest;
                }
            }

            if (requestCompletion != null)
            {
                _ = this.CompleteTokenRequestAsync(requestCompletion);
            }

            return await AwaitWithCancellationAsync(requestTask, cancellationToken).ConfigureAwait(false);
        }

        private bool CanUseCachedToken(bool forceRenew, string rejectedAccessToken)
        {
            if (this.cachedToken == null || DateTimeOffset.UtcNow >= this.cachedTokenUsableUntilUtc)
            {
                return false;
            }

            if (!forceRenew)
            {
                return true;
            }

            return !string.IsNullOrEmpty(rejectedAccessToken) &&
                   !string.Equals(this.cachedToken.AccessToken, rejectedAccessToken, StringComparison.Ordinal);
        }

        private async Task CompleteTokenRequestAsync(TaskCompletionSource<OAuthTokenResponse> requestCompletion)
        {
            try
            {
                OAuthTokenResponse response = await this.oAuthApi.GetBearerTokenAsync(this.lifetimeToken).ConfigureAwait(false);
                ValidateTokenResponse(response);
                DateTimeOffset usableUntilUtc = CalculateUsableUntilUtc(response.ExpiresIn);

                lock (this.tokenLock)
                {
                    if (this.disposed)
                    {
                        throw new ObjectDisposedException(nameof(OktaOAuthTokenProvider));
                    }

                    this.cachedToken = response;
                    this.cachedTokenUsableUntilUtc = usableUntilUtc;
                    this.tokenRequest = null;
                }

                this.logger.LogInformation(
                    "Obtained an OAuth {TokenType} access token; cached until {UsableUntilLocal:yyyy-MM-dd HH:mm:ss zzz} local time",
                    response.TokenType,
                    usableUntilUtc.ToLocalTime());
                requestCompletion.TrySetResult(response);
            }
            catch (OperationCanceledException) when (this.lifetimeToken.IsCancellationRequested)
            {
                lock (this.tokenLock)
                {
                    this.tokenRequest = null;
                }

                requestCompletion.TrySetCanceled(this.lifetimeToken);
            }
            catch (Exception ex)
            {
                lock (this.tokenLock)
                {
                    this.tokenRequest = null;
                }

                requestCompletion.TrySetException(ex);
                _ = requestCompletion.Task.Exception;
            }
        }

        private async Task OnOAuthRetryAsync(DelegateResult<RestResponse> outcome, int retryCount, Context context, Func<DelegateResult<RestResponse>, int, Context, Task> onRetryAsyncFunc)
        {
            RestRequest request = outcome.Result == null ? null : outcome.Result.Request;
            string rejectedAccessToken = GetAccessToken(request);
            string dpopNonce = GetDpopNonce(outcome);
            OAuthTokenResponse token;

            if (!string.IsNullOrWhiteSpace(dpopNonce))
            {
                token = await this.GetAccessTokenResponseAsync(cancellationToken: this.lifetimeToken).ConfigureAwait(false);
            }
            else
            {
                token = await this.GetAccessTokenResponseAsync(true, rejectedAccessToken, this.lifetimeToken).ConfigureAwait(false);
            }

            SetContextValue(context, AccessTokenContextKey, token.AccessToken);
            SetContextValue(context, TokenTypeContextKey, token.TokenType);

            if (token.IsDpopBound)
            {
                if (request == null)
                {
                    throw new InvalidOperationException("The SDK did not provide the failed request required to generate a DPoP retry proof.");
                }

                Uri absoluteUri = this.CreateAbsoluteRequestUri(ExpandRequestResource(request));
                string dpopProof = this.GetDpopProofJwt(dpopNonce, request.Method.ToString().ToUpperInvariant(), absoluteUri.AbsoluteUri, token.AccessToken);
                SetContextValue(context, DpopJwtContextKey, dpopProof);
            }

            if (onRetryAsyncFunc != null)
            {
                await onRetryAsyncFunc(outcome, retryCount, context).ConfigureAwait(false);
            }
        }

        private Uri CreateAbsoluteRequestUri(string requestUri)
        {
            if (string.IsNullOrWhiteSpace(requestUri))
            {
                throw new InvalidOperationException("The SDK did not provide a request URI required for DPoP proof generation.");
            }

            if (!Uri.TryCreate(requestUri, UriKind.RelativeOrAbsolute, out Uri parsedUri))
            {
                throw new InvalidOperationException("The SDK provided an invalid request URI for DPoP proof generation.");
            }

            Uri absoluteUri = parsedUri.IsAbsoluteUri
                ? parsedUri
                : new Uri(new Uri(this.configuration.OktaDomain, UriKind.Absolute), parsedUri);

            if (!string.Equals(absoluteUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The DPoP request URI must use HTTPS.");
            }

            return absoluteUri;
        }

        private static void ValidateTokenResponse(OAuthTokenResponse response)
        {
            if (response == null)
            {
                throw new InvalidOperationException("The Okta OAuth token endpoint returned no token response.");
            }

            if (string.IsNullOrWhiteSpace(response.AccessToken))
            {
                throw new InvalidOperationException("The Okta OAuth token response did not contain an access_token.");
            }

            if (string.Equals(response.TokenType, "Bearer", StringComparison.OrdinalIgnoreCase))
            {
                response.TokenType = "Bearer";
            }
            else if (string.Equals(response.TokenType, "DPoP", StringComparison.OrdinalIgnoreCase))
            {
                response.TokenType = "DPoP";
            }
            else
            {
                throw new InvalidOperationException($"The Okta OAuth token response contained unsupported token_type '{response.TokenType ?? "(missing)"}'. Expected 'Bearer' or 'DPoP'.");
            }

            if (response.ExpiresIn <= 0)
            {
                throw new InvalidOperationException("The Okta OAuth token response did not contain a positive expires_in value.");
            }
        }

        private static DateTimeOffset CalculateUsableUntilUtc(int expiresInSeconds)
        {
            TimeSpan lifetime = TimeSpan.FromSeconds(expiresInSeconds);
            TimeSpan refreshBuffer = TimeSpan.FromTicks(Math.Min(MaximumRefreshBuffer.Ticks, Math.Max(TimeSpan.FromSeconds(1).Ticks, lifetime.Ticks / 10)));
            return DateTimeOffset.UtcNow.Add(lifetime).Subtract(refreshBuffer);
        }

        private static string ExpandRequestResource(RestRequest request)
        {
            return request.Parameters
                .Where(parameter => parameter.Type == ParameterType.UrlSegment)
                .Aggregate(request.Resource, (current, parameter) => current.Replace("{" + parameter.Name + "}", parameter.Value == null ? string.Empty : parameter.Value.ToString()));
        }

        private static string GetAccessToken(RestRequest request)
        {
            if (request == null)
            {
                return null;
            }

            Parameter authorization = request.Parameters.FirstOrDefault(parameter =>
                string.Equals(parameter.Name, "Authorization", StringComparison.OrdinalIgnoreCase));
            string value = authorization == null ? null : authorization.Value == null ? null : authorization.Value.ToString();

            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            string[] parts = value.Split(new char[] { ' ' }, 2, StringSplitOptions.RemoveEmptyEntries);
            return parts.Length == 2 ? parts[1] : null;
        }

        private static string GetDpopNonce(DelegateResult<RestResponse> outcome)
        {
            if (outcome.Result != null && outcome.Result.Headers != null)
            {
                HeaderParameter header = outcome.Result.Headers.FirstOrDefault(candidate =>
                    string.Equals(candidate.Name, DpopNonceHeaderName, StringComparison.OrdinalIgnoreCase));

                if (header != null && header.Value != null)
                {
                    return header.Value.ToString();
                }
            }

            ApiException apiException = outcome.Exception as ApiException;

            if (apiException != null && apiException.Headers != null && apiException.Headers.TryGetValue(DpopNonceHeaderName, out System.Collections.Generic.IList<string> values))
            {
                return values.FirstOrDefault();
            }

            return null;
        }

        private static void RemoveHeader(RequestOptions requestOptions, string name)
        {
            foreach (string existingName in requestOptions.HeaderParameters.Keys.Where(key => string.Equals(key, name, StringComparison.OrdinalIgnoreCase)).ToArray())
            {
                requestOptions.HeaderParameters.Remove(existingName);
            }
        }

        private static void SetContextValue(Context context, string key, object value)
        {
            string existingKey = context.Keys.FirstOrDefault(candidate => string.Equals(candidate, key, StringComparison.OrdinalIgnoreCase));

            if (existingKey != null)
            {
                context.Remove(existingKey);
            }

            context.Add(key, value);
        }

        private static async Task<OAuthTokenResponse> AwaitWithCancellationAsync(Task<OAuthTokenResponse> task, CancellationToken cancellationToken)
        {
            if (!cancellationToken.CanBeCanceled || task.IsCompleted)
            {
                return await task.ConfigureAwait(false);
            }

            TaskCompletionSource<bool> cancellationCompletion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            using (cancellationToken.Register(() => cancellationCompletion.TrySetResult(true)))
            {
                Task completedTask = await Task.WhenAny(task, cancellationCompletion.Task).ConfigureAwait(false);

                if (completedTask != task)
                {
                    throw new OperationCanceledException(cancellationToken);
                }
            }

            return await task.ConfigureAwait(false);
        }

        private void ThrowIfDisposed()
        {
            if (this.disposed)
            {
                throw new ObjectDisposedException(nameof(OktaOAuthTokenProvider));
            }
        }
    }
}
