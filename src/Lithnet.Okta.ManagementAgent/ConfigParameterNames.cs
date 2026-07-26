namespace Lithnet.Okta.ManagementAgent
{
    internal static class ConfigParameterNames
    {
        internal const string AuthenticationMethod = "Authentication method";

        internal const string ApiKey = "API key";

        internal const string OAuthClientId = "OAuth client ID";

        internal const string PrivateJsonWebKeyFile = "Private JWK file path";

        internal const string CertificateThumbprint = "Certificate thumbprint";

        internal const string TenantUrl = "Tenant URL";

        internal const string IncludeBuiltInGroups = "Include built-in groups";

        internal const string IncludeAppGroups = "Include app groups";

        internal const string UserDeprovisioningAction = "User deprovisioning action";

        internal const string ActivateNewUsers = "Activate new users";

        internal const string SendActivationEmailToNewUsers = "Send activation email to new users";

        internal const string LogFileParameterName = "Log file";

        internal const string LogLevelParameterName = "Log level";

        internal const string LogDaysParameterName = "Number of days to retain logs";

        internal const string HttpClientTimeout = "HTTP client timeout (seconds)";
    }
}
