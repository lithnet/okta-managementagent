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
        private readonly ILogger<SchemaProvider> logger;

        public SchemaProvider(OktaClientProvider clientProvider, ILogger<SchemaProvider> logger)
        {
            this.schemaApi = clientProvider.GetSchemaApi();
            this.logger = logger;
        }

        public async Task<Schema> GetMmsSchemaAsync()
        {
            Schema mmsSchema = new Schema();
            SchemaType mmsType = await this.GetSchemaTypeUser();
            mmsSchema.Types.Add(mmsType);

            mmsType = this.GetSchemaTypeGroup();
            mmsSchema.Types.Add(mmsType);

            return mmsSchema;
        }

        private SchemaType GetSchemaTypeGroup()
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

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("name", AttributeType.String, AttributeOperation.ImportExport);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("description", AttributeType.String, AttributeOperation.ImportExport);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateMultiValuedAttribute("member", AttributeType.Reference, AttributeOperation.ImportExport);
            mmsType.Attributes.Add(mmsAttribute);

            return mmsType;
        }

        private async Task<SchemaType> GetSchemaTypeUser()
        {
            SchemaType mmsType = SchemaType.Create("user", true);
            SchemaAttribute mmsAttribute = SchemaAttribute.CreateAnchorAttribute("id", AttributeType.String, AttributeOperation.ImportOnly);
            mmsType.Attributes.Add(mmsAttribute);

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("status", AttributeType.String);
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

            mmsAttribute = SchemaAttribute.CreateSingleValuedAttribute("suspended", AttributeType.Boolean, AttributeOperation.ImportExport);
            mmsType.Attributes.Add(mmsAttribute);

            await foreach (SchemaAttribute a in this.GetSchemaJsonAsync())
            {
                mmsType.Attributes.Add(a);
            }

            return mmsType;
        }

        internal async IAsyncEnumerable<SchemaAttribute> GetSchemaJsonAsync()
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

            foreach (SchemaAttribute schemaAttribute in this.GetAttributesFromDefinition(definitions, "base"))
            {
                yield return schemaAttribute;
            }

            foreach (SchemaAttribute schemaAttribute in this.GetAttributesFromDefinition(definitions, "custom"))
            {
                yield return schemaAttribute;
            }
        }

        private IEnumerable<SchemaAttribute> GetAttributesFromDefinition(JObject definitions, string definitionName)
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

                SchemaAttribute attribute = SchemaProvider.CreateSchemaAttribute(property.Name, values);
                this.logger.LogInformation($"Got attribute {property.Name} of type {attribute.DataType} and is mv {attribute.IsMultiValued}");
                yield return attribute;
            }
        }

        internal static SchemaAttribute CreateSchemaAttribute(string name, JObject values)
        {
            string mutability = GetRequiredString(values, "mutability", name);
            AttributeOperation operation = SchemaProvider.GetAttributeOperationFromMutability(mutability);
            bool isMultivalued = SchemaProvider.IsMultivalued(values);
            AttributeType type = SchemaProvider.GetTypeForAttribute(values, isMultivalued);

            if (name == "managerId")
            {
                type = AttributeType.Reference;
            }

            if (isMultivalued)
            {
                return SchemaAttribute.CreateMultiValuedAttribute(name, type, operation);
            }

            return SchemaAttribute.CreateSingleValuedAttribute(name, type, operation);
        }

        internal static bool IsMultivalued(JObject values)
        {
            return string.Equals(GetRequiredString(values, "type", "schema attribute"), "array", StringComparison.OrdinalIgnoreCase);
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
            switch (typeName)
            {
                case "boolean":
                    return AttributeType.Boolean;

                case "integer":
                    return AttributeType.Integer;

                case "number":
                case "string":
                    return AttributeType.String;

                default:
                    throw new InvalidOperationException($"Okta returned the unsupported schema attribute type '{typeName}'.");
            }
        }

        internal static AttributeOperation GetAttributeOperationFromMutability(string value)
        {
            switch (value.ToUpperInvariant())
            {
                case "READ_WRITE":
                    return AttributeOperation.ImportExport;

                case "WRITE_ONLY":
                case "WRITE":
                    return AttributeOperation.ExportOnly;

                case "IMMUTABLE":
                case "READ_ONLY":
                case "READ":
                    return AttributeOperation.ImportOnly;

                default:
                    throw new InvalidOperationException($"Okta returned the unsupported schema attribute mutability '{value}'.");
            }
        }
    }
}
