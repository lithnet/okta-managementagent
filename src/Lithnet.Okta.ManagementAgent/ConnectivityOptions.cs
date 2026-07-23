using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Collections.Generic;
using Lithnet.Ecma2Framework;

namespace Lithnet.Okta.ManagementAgent
{
    [ConnectivityConfiguration]
    public class ConnectivityOptions : IValidatableObject
    {
        [LabelParameter("Logging settings")]

        [Required]
        [StringParameter(ConfigParameterNames.LogFileParameterName)]
        public string LogFile { get; set; }

        [Required]
        [DefaultValue("Info")]
        [DropdownParameter(ConfigParameterNames.LogLevelParameterName, false, new string[] { "Trace", "Debug", "Info", "Warn", "Error", "Fatal" })]
        public string LogLevel { get; set; }

        [StringParameter(ConfigParameterNames.LogDaysParameterName)]
        [DefaultValue(30)]
        public int? LogRotationDays { get; set; }

        [DividerParameter]
        [LabelParameter("API settings")]

        [Required]
        [DefaultValue(OktaAuthenticationMethods.ApiToken)]
        [DropdownParameter(ConfigParameterNames.AuthenticationMethod, false, new string[] { OktaAuthenticationMethods.ApiToken, OktaAuthenticationMethods.OAuthPrivateJsonWebKey, OktaAuthenticationMethods.OAuthX509Certificate })]
        public string AuthenticationMethod { get; set; } = OktaAuthenticationMethods.ApiToken;

        [EncryptedStringParameter(ConfigParameterNames.ApiKey)]
        public string ApiKey { get; set; }

        [StringParameter(ConfigParameterNames.OAuthClientId)]
        public string OAuthClientId { get; set; }

        [StringParameter(ConfigParameterNames.PrivateJsonWebKeyFile)]
        public string PrivateJsonWebKeyFile { get; set; }

        [StringParameter(ConfigParameterNames.CertificateThumbprint)]
        public string CertificateThumbprint { get; set; }

        [Required]
        [StringParameter(ConfigParameterNames.TenantUrl)]
        [Url]
        public string TenantUrl { get; set; }

        [DividerParameter]
        [LabelParameter("Advanced settings")]

        [DefaultValue(120)]
        [StringParameter(ConfigParameterNames.HttpClientTimeout)]
        public int? HttpClientTimeout { get; set; }

        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            if (this.AuthenticationMethod == OktaAuthenticationMethods.ApiToken)
            {
                if (string.IsNullOrWhiteSpace(this.ApiKey))
                {
                    yield return new ValidationResult("An API key is required when API token authentication is selected.", new string[] { nameof(this.ApiKey) });
                }

                yield break;
            }

            if (this.AuthenticationMethod == OktaAuthenticationMethods.OAuthPrivateJsonWebKey)
            {
                if (string.IsNullOrWhiteSpace(this.OAuthClientId))
                {
                    yield return new ValidationResult("An OAuth client ID is required when private JWK authentication is selected.", new string[] { nameof(this.OAuthClientId) });
                }

                if (string.IsNullOrWhiteSpace(this.PrivateJsonWebKeyFile))
                {
                    yield return new ValidationResult("A private JWK file is required when private JWK authentication is selected.", new string[] { nameof(this.PrivateJsonWebKeyFile) });
                }

                yield break;
            }

            if (this.AuthenticationMethod == OktaAuthenticationMethods.OAuthX509Certificate)
            {
                if (string.IsNullOrWhiteSpace(this.OAuthClientId))
                {
                    yield return new ValidationResult("An OAuth client ID is required when X.509 certificate authentication is selected.", new string[] { nameof(this.OAuthClientId) });
                }

                if (string.IsNullOrWhiteSpace(this.CertificateThumbprint))
                {
                    yield return new ValidationResult("A certificate thumbprint is required when X.509 certificate authentication is selected.", new string[] { nameof(this.CertificateThumbprint) });
                }

                yield break;
            }

            yield return new ValidationResult($"The authentication method '{this.AuthenticationMethod}' is not supported.", new string[] { nameof(this.AuthenticationMethod) });
        }
    }
}
