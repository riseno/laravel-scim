//! RFC 7644 §4's discovery documents: what the server supports, its resource types, and RFC
//! 7643's schemas, which scim_v2 embeds.

use scim_v2::models::scim_schema::get_schemas;
use scim_v2::schema_urns;
use serde_json::{Value, json};

/// `/ServiceProviderConfig`, under `base`, the SCIM base URL. It has no `documentationUri`: that
/// is the application's help for its customers, which the package doesn't know.
pub(crate) fn service_provider_config(base: &str, max_results: u32) -> Value {
    json!({
        "schemas": [schema_urns::SERVICE_PROVIDER_CONFIG],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": max_results },
        "changePassword": { "supported": false },
        "sort": { "supported": true },
        "etag": { "supported": true },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "The organization's SCIM token, sent as `Authorization: Bearer <token>`.",
            "primary": true,
        }],
        "meta": { "resourceType": "ServiceProviderConfig", "location": format!("{base}/ServiceProviderConfig") },
    })
}

/// `/ResourceTypes`: Users, with the enterprise extension, and Groups.
pub(crate) fn resource_types(base: &str) -> Vec<Value> {
    [
        ("User", "/Users", "User Account", schema_urns::USER),
        ("Group", "/Groups", "Group", schema_urns::GROUP),
    ]
    .into_iter()
    .map(|(name, endpoint, description, schema)| {
        let mut resource_type = json!({
            "schemas": [schema_urns::RESOURCE_TYPE],
            "id": name,
            "name": name,
            "endpoint": endpoint,
            "description": description,
            "schema": schema,
            "meta": { "resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/{name}") },
        });
        if name == "User" {
            resource_type["schemaExtensions"] =
                json!([{ "schema": schema_urns::ENTERPRISE_USER, "required": false }]);
        }
        resource_type
    })
    .collect()
}

/// `/Schemas`: RFC 7643's User, Group and enterprise User schemas, each a resource of the Schema
/// schema (§8.7.1).
pub(crate) fn schemas(base: &str) -> Vec<Value> {
    get_schemas(vec!["user", "group", "enterprise_user"])
        .expect("scim_v2 embeds these schemas")
        .into_iter()
        .filter_map(|schema| serde_json::to_value(schema).ok())
        .map(|mut schema| {
            let id = schema["id"].as_str().unwrap_or_default().to_owned();
            schema["schemas"] = json!([schema_urns::SCHEMA]);
            schema["meta"] =
                json!({ "resourceType": "Schema", "location": format!("{base}/Schemas/{id}") });
            schema
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documents_describe_the_server() {
        let config = service_provider_config("https://app.test/scim/v2", 200);
        assert_eq!(config["bulk"]["supported"], false);
        assert_eq!(config["filter"]["maxResults"], 200);
        assert_eq!(
            resource_types("b")[0]["schemaExtensions"][0]["required"],
            false
        );
        let schemas = schemas("b");
        assert_eq!(schemas.len(), 3);
        assert!(
            schemas
                .iter()
                .any(|schema| schema["id"] == schema_urns::ENTERPRISE_USER)
        );
    }
}
