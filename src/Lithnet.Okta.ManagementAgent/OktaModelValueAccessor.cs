using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Runtime.Serialization;
using Newtonsoft.Json.Linq;
using Okta.Sdk.Model;

namespace Lithnet.Okta.ManagementAgent
{
    internal static class OktaModelValueAccessor
    {
        private static readonly ConcurrentDictionary<Type, IReadOnlyDictionary<string, PropertyInfo>> SerializableProperties = new ConcurrentDictionary<Type, IReadOnlyDictionary<string, PropertyInfo>>();

        public static object GetUserValue(User user, string name)
        {
            if (user == null)
            {
                throw new ArgumentNullException(nameof(user));
            }

            object value = GetValue(user, name);

            if (value == null)
            {
                value = GetUserProfileValue(user.Profile, name);
            }

            return NormalizeValue(value);
        }

        public static object GetUserProfileValue(UserProfile profile, string name)
        {
            if (profile == null)
            {
                return null;
            }

            object value = GetValue(profile, name);

            if (value == null && profile.AdditionalProperties != null)
            {
                profile.AdditionalProperties.TryGetValue(name, out value);
            }

            return NormalizeValue(value);
        }

        public static void SetUserProfileValue(UserProfile profile, string name, object value)
        {
            if (profile == null)
            {
                throw new ArgumentNullException(nameof(profile));
            }

            if (string.IsNullOrWhiteSpace(name))
            {
                throw new ArgumentException("A profile property name is required.", nameof(name));
            }

            IReadOnlyDictionary<string, PropertyInfo> properties = GetSerializableProperties(profile.GetType());

            if (properties.TryGetValue(name, out PropertyInfo property))
            {
                property.SetValue(profile, ConvertValue(value, property.PropertyType));
                return;
            }

            if (profile.AdditionalProperties == null)
            {
                profile.AdditionalProperties = new Dictionary<string, object>(StringComparer.Ordinal);
            }

            profile.AdditionalProperties[name] = value;
        }

        public static IList<object> ToObjectList(object value)
        {
            List<object> items = new List<object>();

            if (value == null)
            {
                return items;
            }

            if (value is string)
            {
                throw new InvalidOperationException("A scalar string value cannot be treated as a multivalued profile property.");
            }

            if (value is not IEnumerable enumerable)
            {
                throw new InvalidOperationException($"The profile value of type '{value.GetType().Name}' cannot be treated as a multivalued property.");
            }

            foreach (object item in enumerable)
            {
                items.Add(NormalizeValue(item));
            }

            return items;
        }

        public static object GetGroupValue(Group group, string name)
        {
            if (group == null)
            {
                throw new ArgumentNullException(nameof(group));
            }

            object value = GetValue(group, name);

            if (value == null && group.Profile != null)
            {
                value = GetValue(group.Profile.ActualInstance, name);

                if (value == null)
                {
                    IDictionary<string, object> additionalProperties = GetAdditionalProperties(group.Profile.ActualInstance);

                    if (additionalProperties != null)
                    {
                        additionalProperties.TryGetValue(name, out value);
                    }
                }
            }

            return NormalizeValue(value);
        }

        private static IDictionary<string, object> GetAdditionalProperties(object model)
        {
            if (model == null)
            {
                return null;
            }

            PropertyInfo property = model.GetType().GetProperty("AdditionalProperties", BindingFlags.Instance | BindingFlags.Public);
            return property == null ? null : property.GetValue(model) as IDictionary<string, object>;
        }

        private static object GetValue(object model, string name)
        {
            if (model == null || string.IsNullOrWhiteSpace(name))
            {
                return null;
            }

            IReadOnlyDictionary<string, PropertyInfo> properties = GetSerializableProperties(model.GetType());
            return properties.TryGetValue(name, out PropertyInfo property) ? property.GetValue(model) : null;
        }

        private static IReadOnlyDictionary<string, PropertyInfo> GetSerializableProperties(Type type)
        {
            return SerializableProperties.GetOrAdd(type, modelType =>
            {
                Dictionary<string, PropertyInfo> properties = new Dictionary<string, PropertyInfo>(StringComparer.Ordinal);

                foreach (PropertyInfo property in modelType.GetProperties(BindingFlags.Instance | BindingFlags.Public))
                {
                    DataMemberAttribute dataMember = property.GetCustomAttribute<DataMemberAttribute>();

                    if (dataMember != null && !string.IsNullOrWhiteSpace(dataMember.Name))
                    {
                        properties[dataMember.Name] = property;
                    }
                }

                return properties;
            });
        }

        private static object NormalizeValue(object value)
        {
            if (value is DateTimeOffset dateTimeOffset)
            {
                return dateTimeOffset.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);
            }

            if (value is StringEnum stringEnum)
            {
                return stringEnum.Value;
            }

            if (value is JValue jsonValue)
            {
                return jsonValue.Value;
            }

            if (value is JArray jsonArray)
            {
                return jsonArray.Select(NormalizeValue).ToList();
            }

            if (value is JObject jsonObject)
            {
                return jsonObject.ToObject<Dictionary<string, object>>();
            }

            return value;
        }

        private static object ConvertValue(object value, Type targetType)
        {
            if (value == null || targetType.IsInstanceOfType(value))
            {
                return value;
            }

            try
            {
                return JToken.FromObject(value).ToObject(targetType);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is InvalidOperationException)
            {
                throw new InvalidOperationException($"The value for profile property type '{targetType.Name}' could not be converted.", ex);
            }
        }
    }
}
