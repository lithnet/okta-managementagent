using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Lithnet.Ecma2Framework;
using Microsoft.Extensions.Logging;
using Microsoft.MetadirectoryServices;
using Newtonsoft.Json.Linq;
using Okta.Sdk.Api;
using Okta.Sdk.Model;

namespace Lithnet.Okta.ManagementAgent
{
    internal class SchemaProvider : ISchemaProvider
    {
        private readonly ISchemaApi schemaApi;
        private readonly OktaClientProvider clientProvider;
        private readonly ILogger<SchemaProvider> logger;

        public SchemaProvider(OktaClientProvider clientProvider, ILogger<SchemaProvider> logger)
        {
            this.clientProvider = clientProvider;
            this.schemaApi = clientProvider.GetSchemaApi();
            this.logger = logger;
        }

        public async Task<Schema> GetMmsSchemaAsync()
        {
            Schema mmsSchema = new Schema();
            OktaSchemaCapabilities capabilities = await this.clientProvider.GetSchemaCapabilitiesAsync().ConfigureAwait(false);

            if (capabilities.IncludeUsers)
            {
                SchemaType userType = await this.GetSchemaTypeUser(capabilities.AllowUserExport).ConfigureAwait(false);
                mmsSchema.Types.Add(userType);
            }

            if (capabilities.IncludeGroups)
            {
                SchemaType groupType = GetSchemaTypeGroup(capabilities.AllowGroupExport);
                mmsSchema.Types.Add(groupType);
            }

            return mmsSchema;
        }

        internal static SchemaType GetSchemaTypeGroup(bool allowExport)
        {
            SchemaType mmsType = SchemaType.Create("group", true);
            SchemaAttribute mmsAttribute = SchemaAttribute.CreateAnchorAttribute("id", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("created", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("lastUpdated", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("lastMembershipUpdated", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("type", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            AttributeOperation writableOperation = allowExport ? AttributeOperation.ImportExport : AttributeOperation.ImportOnly;

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("name", AttributeType.String, writableOperation);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("description", AttributeType.String, writableOperation);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateMultiValuedAttribute("member", AttributeType.Reference, writableOperation);
            mmsType.Attributes.Add(mmsAttribute);

            return mmsType;
        }

        private async Task<SchemaType> GetSchemaTypeUser(bool allowExport)
        {
            SchemaType mmsType = CreateBaseUserSchemaType(allowExport);

            await foreach (SchemaAttribute attribute in this.GetSchemaJsonAsync(allowExport))
            {
                mmsType.Attributes.Add(attribute);
            }

            return mmsType;
        }

        internal static SchemaType CreateBaseUserSchemaType(bool allowExport)
        {
            SchemaType mmsType = SchemaType.Create("user", true);
            SchemaAttribute mmsAttribute = SchemaAttribute.CreateAnchorAttribute("id", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("status", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("created", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("activated", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("statusChanged", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("lastLogin", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("lastUpdated", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("passwordChanged", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("provider.type", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("provider.name", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateMultiValuedAttribute("enrolledFactors", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateMultiValuedAttribute("availableFactors", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            AttributeOperation suspendedOperation = allowExport ? AttributeOperation.ImportExport : AttributeOperation.ImportOnly;
            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("suspended", AttributeType.Boolean, suspendedOperation);
            mmsType.Attributes.Add(mmsAttribute);

            return mmsType;
        }

        internal async IAsyncEnumerable<SchemaAttribute> GetSchemaJsonAsync(bool allowExport = true)
        {
            UserSchema result = await this.schemaApi.GetUserSchemaAsync("default");

            if (result == null)
            {
                throw new InvalidOperationException("Okta returned no default user schema.");
            }

            JObject schema = JObject.Parse(result.ToJson());
            JObject definitions = schema["definitions"] as JObject;

            if (definitions == null)
            {
                throw new InvalidOperationException("The default Okta user schema response did not contain a definitions object.");
            }

            foreach (SchemaAttribute schemaAttribute in this.GetAttributesFromDefinition(definitions, "base", allowExport))
            {
                yield return schemaAttribute;
            }

            foreach (SchemaAttribute schemaAttribute in this.GetAttributesFromDefinition(definitions, "custom", allowExport))
            {
                yield return schemaAttribute;
            }
        }

        private IEnumerable<SchemaAttribute> GetAttributesFromDefinition(JObject definitions, string definitionName, bool allowExport)
        {
            if (!definitions.TryGetValue(definitionName, StringComparison.Ordinal, out JToken definitionToken))
            {
                this.logger.LogError($"The definition for type {definitionName} was not found in the response");
                yield break;
            }

            JObject definitionObject = definitionToken as JObject;

            if (definitionObject == null)
            {
                this.logger.LogInformation($"The definition for type {definitionName} was null");
                yield break;
            }

            if (!definitionObject.TryGetValue("properties", StringComparison.Ordinal, out JToken propertiesToken))
            {
                this.logger.LogError($"The definition for type {definitionName} was did not contain any properties");
                yield break;
            }

            JObject properties = propertiesToken as JObject;

            if (properties == null)
            {
                this.logger.LogInformation($"The properties definition for {definitionName} were missing");
                yield break;
            }

            foreach (JProperty property in properties.Properties())
            {
                JObject values = property.Value as JObject;

                if (values == null)
                {
                    this.logger.LogWarning($"Missing value set for property {property.Name}");
                    continue;
                }

                SchemaAttribute attribute = SchemaProvider.CreateSchemaAttribute(property.Name, values, allowExport);

                if (attribute == null)
                {
                    continue;
                }

                this.logger.LogInformation($"Got attribute {property.Name} of type {attribute.DataType} and is mv {attribute.IsMultiValued}");
                yield return attribute;
            }
        }

        internal static SchemaAttribute CreateSchemaAttribute(string name, JObject values, bool allowExport = true)
        {
            string mutability = GetRequiredString(values, "mutability", name);
            AttributeOperation? operation = SchemaProvider.GetAttributeOperationFromMutability(mutability, allowExport);

            if (!operation.HasValue)
            {
                return null;
            }

            bool isMultivalued = SchemaProvider.IsMultivalued(values);
            AttributeType type = SchemaProvider.GetTypeForAttribute(values, isMultivalued);

            if (name == "managerId")
            {
                type = AttributeType.Reference;
            }

            if (isMultivalued)
            {
                return SchemaAttribute.CreateMultiValuedAttribute(name, type, operation.Value);
            }

            return SchemaAttribute.CreateSingleValuedAttribute(name, type, operation.Value);
        }

        internal static bool IsMultivalued(JObject values)
        {
            UserSchemaAttributeType type = new UserSchemaAttributeType(GetRequiredString(values, "type", "schema attribute"));
            return type == UserSchemaAttributeType.Array;
        }

        internal static AttributeType GetTypeForAttribute(JObject values, bool isMultivalued)
        {
            if (isMultivalued)
            {
                return GetTypeForMultivaluedAttribute(values);
            }
            else
            {
                return GetTypeForSingleValuedAttribute(values);
            }
        }

        private static AttributeType GetTypeForSingleValuedAttribute(JObject values)
        {
            return GetAttributeType(GetRequiredString(values, "type", "schema attribute").ToLowerInvariant());
        }

        private static AttributeType GetTypeForMultivaluedAttribute(JObject values)
        {
            JObject items = values["items"] as JObject;

            if (items == null)
            {
                throw new InvalidOperationException("The multivalued schema attribute did not contain an items object.");
            }

            return GetAttributeType(GetRequiredString(items, "type", "multivalued schema attribute").ToLowerInvariant());
        }

        private static string GetRequiredString(JObject value, string propertyName, string context)
        {
            JToken token = value[propertyName];

            if (token == null || token.Type == JTokenType.Null || string.IsNullOrWhiteSpace(token.ToString()))
            {
                throw new InvalidOperationException($"The {context} did not contain a non-empty '{propertyName}' value.");
            }

            return token.ToString();
        }

        private static AttributeType GetAttributeType(string typeName)
        {
            UserSchemaAttributeType type = new UserSchemaAttributeType(typeName);

            if (type == UserSchemaAttributeType.Boolean)
            {
                return AttributeType.Boolean;
            }

            if (type == UserSchemaAttributeType.Integer)
            {
                return AttributeType.Integer;
            }

            if (type == UserSchemaAttributeType.Number || type == UserSchemaAttributeType.String)
            {
                return AttributeType.String;
            }

            throw new InvalidOperationException($"Okta returned the unsupported schema attribute type '{typeName}'.");
        }

        internal static AttributeOperation GetAttributeOperationFromMutability(string value)
        {
            AttributeOperation? operation = GetAttributeOperationFromMutability(value, true);

            if (!operation.HasValue)
            {
                throw new InvalidOperationException($"Okta returned the unsupported schema attribute mutability '{value}'.");
            }

            return operation.Value;
        }

        private static AttributeOperation? GetAttributeOperationFromMutability(string value, bool allowExport)
        {
            UserSchemaAttributeMutabilityString mutability = new UserSchemaAttributeMutabilityString(value);

            if (mutability == UserSchemaAttributeMutabilityString.READWRITE)
            {
                return allowExport ? AttributeOperation.ImportExport : AttributeOperation.ImportOnly;
            }

            if (mutability == UserSchemaAttributeMutabilityString.WRITEONLY)
            {
                return allowExport ? AttributeOperation.ExportOnly : null;
            }

            if (mutability == UserSchemaAttributeMutabilityString.IMMUTABLE ||
                mutability == UserSchemaAttributeMutabilityString.READONLY)
            {
                return AttributeOperation.ImportOnly;
            }

            throw new InvalidOperationException($"Okta returned the unsupported schema attribute mutability '{value}'.");
        }
    }
}
