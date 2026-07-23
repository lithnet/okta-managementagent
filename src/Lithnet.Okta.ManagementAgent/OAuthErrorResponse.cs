using System.Text.Json.Serialization;

namespace Lithnet.Okta.ManagementAgent
{
    internal class OAuthErrorResponse
    {
        [JsonPropertyName("error")]
        public string Error { get; set; }

        [JsonPropertyName("error_description")]
        public string ErrorDescription { get; set; }
    }
}
