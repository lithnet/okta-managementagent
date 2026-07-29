using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Okta.Sdk.Api;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent
{
    internal class OktaClientProvider : IDisposable
    {
        private readonly object initializationLock = new object();
        private readonly ILogger<OktaClientProvider> logger;
        private readonly ConnectivityOptions connectivityOptions;
        private readonly OktaMAConfigSection maConfig;
        private bool disposed;
        private HttpMessageHandler httpMessageHandler;
        private OktaOAuthTokenProvider oAuthTokenProvider;
        private IUserApi userApi;
        private IGroupApi groupApi;
        private ISchemaApi schemaApi;
        private IUserLifecycleApi userLifecycleApi;
        private IUserFactorApi userFactorApi;
        private IUserCredApi userCredApi;

        public OktaClientProvider(ILogger<OktaClientProvider> logger, IOptions<ConnectivityOptions> connectivityOptions, IOptions<OktaMAConfigSection> maConfig)
        {
            this.logger = logger;
            this.connectivityOptions = connectivityOptions.Value;
            this.maConfig = maConfig.Value;
        }

        public IUserApi GetUserApi()
        {
            this.EnsureInitialized();
            return this.userApi;
        }

        public IGroupApi GetGroupApi()
        {
            this.EnsureInitialized();
            return this.groupApi;
        }

        public ISchemaApi GetSchemaApi()
        {
            this.EnsureInitialized();
            return this.schemaApi;
        }

        public IUserLifecycleApi GetUserLifecycleApi()
        {
            this.EnsureInitialized();
            return this.userLifecycleApi;
        }

        public IUserFactorApi GetUserFactorApi()
        {
            this.EnsureInitialized();
            return this.userFactorApi;
        }

        public IUserCredApi GetUserCredApi()
        {
            this.EnsureInitialized();
            return this.userCredApi;
        }

        public async Task<OktaSchemaCapabilities> GetSchemaCapabilitiesAsync()
        {
            this.EnsureInitialized();

            if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.ApiToken)
            {
                return OktaSchemaCapabilities.CreateForApiToken();
            }

            OAuthTokenResponse token = await this.oAuthTokenProvider.GetAccessTokenResponseAsync().ConfigureAwait(false);
            IReadOnlyCollection<string> grantedScopes = OktaOAuthScopes.GetGrantedScopes(token.Scope);
            this.logger.LogInformation("OAuth scopes available during schema discovery: {GrantedScopes}", string.Join(" ", grantedScopes));
            return OktaSchemaCapabilities.CreateForOAuth(grantedScopes);
        }

        public void Dispose()
        {
            lock (this.initializationLock)
            {
                if (this.disposed)
                {
                    return;
                }

                this.disposed = true;

                try
                {
                    this.oAuthTokenProvider?.Dispose();
                }
                finally
                {
                    this.oAuthTokenProvider = null;
                    this.httpMessageHandler?.Dispose();
                    this.httpMessageHandler = null;
                }
            }
        }

        private void EnsureInitialized()
        {
            this.ThrowIfDisposed();

            if (this.userApi != null)
            {
                return;
            }

            lock (this.initializationLock)
            {
                this.ThrowIfDisposed();

                if (this.userApi != null)
                {
                    return;
                }

                this.InitializeClients();
            }
        }

        private void InitializeClients()
        {
            this.logger.LogInformation("Setting up connection to {TenantUrl}", this.connectivityOptions.TenantUrl);

            Configuration configuration = new Configuration
            {
                OktaDomain = this.connectivityOptions.TenantUrl,
                ConnectionTimeout = GetConnectionTimeoutMilliseconds(this.connectivityOptions.HttpClientTimeout),
                MaxRetries = 8,
            };
            HttpMessageHandler createdHttpMessageHandler = OktaHttpMessageHandlerFactory.Create(this.maConfig, this.logger);
            OktaOAuthTokenProvider createdOAuthTokenProvider = null;

            try
            {
                IOAuthTokenProvider selectedOAuthTokenProvider = null;

                if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.ApiToken)
                {
                    if (string.IsNullOrWhiteSpace(this.connectivityOptions.ApiKey))
                    {
                        throw new InvalidOperationException("An API key is required when API token authentication is selected.");
                    }

                    configuration.AuthorizationMode = AuthorizationMode.SSWS;
                    configuration.Token = this.connectivityOptions.ApiKey;
                    this.logger.LogInformation("Using Okta API token authentication");
                }
                else if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.OAuthPrivateJsonWebKey ||
                         this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.OAuthX509Certificate)
                {
                    Uri tokenEndpoint = CreateTokenEndpoint(this.connectivityOptions.TenantUrl);
                    IClientAssertionProvider assertionProvider = this.CreateAssertionProvider();
                    OktaClientAssertionJwtGenerator assertionJwtGenerator = new OktaClientAssertionJwtGenerator(assertionProvider, tokenEndpoint, this.connectivityOptions.OAuthClientId);

                    configuration.AuthorizationMode = AuthorizationMode.PrivateKey;
                    configuration.ClientId = this.connectivityOptions.OAuthClientId;
                    configuration.Scopes = new HashSet<string>(OktaOAuthScopes.Requested, StringComparer.Ordinal);
                    configuration.PrivateKey = assertionProvider.GetPublicJsonWebKeyConfiguration();
                    ValidatePublicSignerDescriptor(configuration.PrivateKey);

                    OktaApiClientOptions tokenClientOptions = new OktaApiClientOptions(configuration, NullOAuthTokenProvider.Instance, httpMessageHandler: createdHttpMessageHandler);
                    ApiClient tokenClient = new ApiClient(tokenClientOptions);
                    OktaDpopProofJwtGenerator dpopProofJwtGenerator = new OktaDpopProofJwtGenerator(configuration);

                    try
                    {
                        OAuthApi oAuthApi = new OAuthApi(tokenClient, configuration, assertionJwtGenerator, dpopProofJwtGenerator);
                        createdOAuthTokenProvider = new OktaOAuthTokenProvider(configuration, oAuthApi, dpopProofJwtGenerator, this.logger);
                        dpopProofJwtGenerator = null;
                    }
                    finally
                    {
                        dpopProofJwtGenerator?.Dispose();
                    }

                    selectedOAuthTokenProvider = createdOAuthTokenProvider;
                }
                else
                {
                    throw new InvalidOperationException($"The authentication method '{this.connectivityOptions.AuthenticationMethod}' is not supported.");
                }

                OktaApiClientOptions clientOptions = new OktaApiClientOptions(configuration, selectedOAuthTokenProvider, httpMessageHandler: createdHttpMessageHandler);
                IUserApi createdUserApi = new UserApi(clientOptions);
                IGroupApi createdGroupApi = new GroupApi(clientOptions);
                ISchemaApi createdSchemaApi = new SchemaApi(clientOptions);
                IUserLifecycleApi createdUserLifecycleApi = new UserLifecycleApi(clientOptions);
                IUserFactorApi createdUserFactorApi = new UserFactorApi(clientOptions);
                IUserCredApi createdUserCredApi = new UserCredApi(clientOptions);

                this.userApi = createdUserApi;
                this.groupApi = createdGroupApi;
                this.schemaApi = createdSchemaApi;
                this.userLifecycleApi = createdUserLifecycleApi;
                this.userFactorApi = createdUserFactorApi;
                this.userCredApi = createdUserCredApi;
                this.oAuthTokenProvider = createdOAuthTokenProvider;
                this.httpMessageHandler = createdHttpMessageHandler;
            }
            catch
            {
                try
                {
                    createdOAuthTokenProvider?.Dispose();
                }
                finally
                {
                    createdHttpMessageHandler.Dispose();
                }

                throw;
            }
        }

        private IClientAssertionProvider CreateAssertionProvider()
        {
            if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.OAuthPrivateJsonWebKey)
            {
                this.logger.LogInformation("Using OAuth private_key_jwt authentication with a private JWK file");
                return new JsonWebKeyFileClientAssertionProvider(this.connectivityOptions.PrivateJsonWebKeyFile);
            }

            this.logger.LogInformation("Using OAuth private_key_jwt authentication with an X.509 certificate from CurrentUser\\My or LocalMachine\\My");

            if (this.maConfig.EnforceX509CertificateValidityPeriod)
            {
                this.logger.LogInformation("X.509 certificate validity-period enforcement is enabled");
            }

            ICertificateProvider certificateProvider = new WindowsCertificateProvider();
            return new X509CertificateClientAssertionProvider(
                certificateProvider,
                this.connectivityOptions.CertificateThumbprint,
                enforceCertificateValidityPeriod: this.maConfig.EnforceX509CertificateValidityPeriod);
        }

        private static int GetConnectionTimeoutMilliseconds(int? timeoutSeconds)
        {
            int seconds = timeoutSeconds ?? 120;

            if (seconds <= 0)
            {
                throw new InvalidOperationException("The HTTP client timeout must be greater than zero seconds.");
            }

            try
            {
                return checked(seconds * 1000);
            }
            catch (OverflowException ex)
            {
                throw new InvalidOperationException("The HTTP client timeout is too large.", ex);
            }
        }

        private static Uri CreateTokenEndpoint(string tenantUrl)
        {
            if (!Uri.TryCreate(tenantUrl, UriKind.Absolute, out Uri tenantUri))
            {
                throw new InvalidOperationException("The configured tenant URL is not a valid absolute URI.");
            }

            if (!string.Equals(tenantUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The configured tenant URL must use HTTPS.");
            }

            if (!string.IsNullOrEmpty(tenantUri.Query) || !string.IsNullOrEmpty(tenantUri.Fragment) || tenantUri.AbsolutePath != "/")
            {
                throw new InvalidOperationException("The tenant URL must be the Okta organization root URL and must not contain a path, query string, or fragment.");
            }

            UriBuilder tokenEndpoint = new UriBuilder(tenantUri.Scheme, tenantUri.Host, tenantUri.IsDefaultPort ? -1 : tenantUri.Port, "/oauth2/v1/token");
            return tokenEndpoint.Uri;
        }

        private static void ValidatePublicSignerDescriptor(JsonWebKeyConfiguration descriptor)
        {
            if (descriptor == null)
            {
                throw new InvalidOperationException("The client assertion provider did not supply a public JWK descriptor.");
            }

            if (string.IsNullOrWhiteSpace(descriptor.Kid))
            {
                throw new InvalidOperationException("The public JWK descriptor must contain a key ID.");
            }

            if (string.Equals(descriptor.Kty, "RSA", StringComparison.Ordinal))
            {
                if (string.IsNullOrWhiteSpace(descriptor.N) || string.IsNullOrWhiteSpace(descriptor.E))
                {
                    throw new InvalidOperationException("The RSA public JWK descriptor must contain modulus and exponent values.");
                }
            }
            else if (string.Equals(descriptor.Kty, "EC", StringComparison.Ordinal))
            {
                if (string.IsNullOrWhiteSpace(descriptor.Crv) || string.IsNullOrWhiteSpace(descriptor.X) || string.IsNullOrWhiteSpace(descriptor.Y))
                {
                    throw new InvalidOperationException("The EC public JWK descriptor must contain curve and coordinate values.");
                }
            }
            else
            {
                throw new InvalidOperationException($"The public JWK descriptor contains unsupported key type '{descriptor.Kty ?? "(missing)"}'.");
            }

            if (!string.IsNullOrEmpty(descriptor.D) ||
                !string.IsNullOrEmpty(descriptor.P) ||
                !string.IsNullOrEmpty(descriptor.Q) ||
                !string.IsNullOrEmpty(descriptor.Dp) ||
                !string.IsNullOrEmpty(descriptor.Dq) ||
                !string.IsNullOrEmpty(descriptor.Qi))
            {
                throw new InvalidOperationException("The SDK configuration descriptor must not contain private JWK material.");
            }
        }

        private void ThrowIfDisposed()
        {
            if (this.disposed)
            {
                throw new ObjectDisposedException(nameof(OktaClientProvider));
            }
        }
    }
}
