use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{api::outcome, CheckResult, Finding};

const OPERATION_LIMIT: usize = 250;
const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace", "query",
];

#[derive(Deserialize, Serialize)]
pub struct ApiOperation {
    pub method: String,
    pub path: String,
    pub authentication: String,
    pub undefined_schemes: usize,
}

pub struct ContractReview {
    pub operations: Vec<ApiOperation>,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
    pub truncated: bool,
}

pub fn inspect_contract(text: &str) -> Result<ContractReview, &'static str> {
    let document: Value =
        serde_json::from_str(text).map_err(|_| "Upload a valid OpenAPI JSON document.")?;
    let swagger = document.get("swagger").and_then(Value::as_str) == Some("2.0");
    let openapi = document
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|version| version.starts_with("3."));
    if !swagger && !openapi {
        return Err("The JSON document must declare OpenAPI 3.x or Swagger 2.0.");
    }
    let scheme_defs = if swagger {
        document.get("securityDefinitions")
    } else {
        document.pointer("/components/securitySchemes")
    }
    .and_then(Value::as_object);
    let query_keys = scheme_defs
        .into_iter()
        .flat_map(|schemes| schemes.values())
        .filter(|scheme| {
            scheme.get("type").and_then(Value::as_str) == Some("apiKey")
                && scheme.get("in").and_then(Value::as_str) == Some("query")
        })
        .count();

    let mut http = advertises_http(&document, swagger);
    let mut operations = Vec::new();
    let mut truncated = false;
    'paths: for (path, definition) in document
        .get("paths")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.contains(['?', '#', '\\'])
            || path.len() > 512
        {
            continue;
        }
        if !swagger {
            http |= advertises_http(definition, false);
        }
        for method in METHODS {
            let Some(operation) = definition.get(method).filter(|op| op.is_object()) else {
                continue;
            };
            if operations.len() == OPERATION_LIMIT {
                truncated = true;
                break 'paths;
            }
            http |= advertises_http(operation, swagger);
            let security = operation
                .get("security")
                .or_else(|| document.get("security"));
            let (authentication, undefined_schemes) = match security {
                None => ("Not declared", 0),
                Some(value) => match value.as_array().map(Vec::as_slice) {
                    Some([]) => ("Explicitly public", 0),
                    Some(rules)
                        if rules.iter().all(|rule| {
                            rule.as_object().is_some_and(|schemes| {
                                schemes.values().all(|scopes| {
                                    scopes
                                        .as_array()
                                        .is_some_and(|scopes| scopes.iter().all(Value::is_string))
                                })
                            })
                        }) =>
                    {
                        let undefined = rules
                            .iter()
                            .filter_map(Value::as_object)
                            .flat_map(|group| group.keys())
                            .filter(|name| {
                                scheme_defs.is_none_or(|schemes| !schemes.contains_key(*name))
                            })
                            .collect::<std::collections::BTreeSet<_>>()
                            .len();
                        let name = if rules
                            .iter()
                            .any(|group| group.as_object().is_some_and(|group| group.is_empty()))
                        {
                            "Anonymous access declared"
                        } else if undefined > 0 {
                            "Undefined security scheme"
                        } else {
                            "Authentication declared"
                        };
                        (name, undefined)
                    }
                    _ => ("Unrecognized security declaration", 0),
                },
            };
            operations.push(ApiOperation {
                method: method.to_ascii_uppercase(),
                path: path.clone(),
                authentication: authentication.into(),
                undefined_schemes,
            });
        }
    }

    let unspecified = operations
        .iter()
        .filter(|operation| {
            matches!(
                operation.authentication.as_str(),
                "Not declared" | "Unrecognized security declaration"
            )
        })
        .count();
    let public = operations
        .iter()
        .filter(|operation| {
            matches!(
                operation.authentication.as_str(),
                "Explicitly public" | "Anonymous access declared"
            )
        })
        .count();
    let undefined = operations
        .iter()
        .filter(|operation| operation.undefined_schemes > 0)
        .count();
    let rules = [
        ("contract.security", "Operation security declarations", operations.is_empty().then_some("No inline paths or operations were available."),
            (unspecified + public > 0).then(|| finding!("contract.security", "API operations with missing or public security declarations", "info", 45, "API2:2023", "CWE-862",
                format!("{unspecified} operations lack a recognized declaration and {public} explicitly permit anonymous access. These are contract declarations."),
                "Verify that intentionally public operations are documented and that protected operations declare and enforce their authentication requirements."))),
        ("contract.scheme_refs", "Security scheme references", operations.is_empty().then_some("No inline paths or operations were available."),
            (undefined > 0).then(|| finding!("contract.scheme_refs", "OpenAPI references undefined security schemes", "low", 75, "API8:2023", "CWE-16",
                format!("{undefined} operations reference security schemes absent from the document's definitions."),
                "Define the referenced schemes or correct the operation's security requirements."))),
        ("contract.http", "Declared transport", None,
            http.then(|| finding!("contract.http", "Contract advertises HTTP", "low", 65, "API8:2023", "CWE-319",
                "At least one reviewed server or scheme definition advertises plain HTTP.",
                "Provide HTTPS server URLs for production API clients."))),
        ("contract.query_key", "Declared API key location", scheme_defs.is_none().then_some("The document does not define security schemes."),
            (query_keys > 0).then(|| finding!("contract.query_key", "API key declared in the query string", "medium", 65, "API2:2023", "CWE-598",
                format!("{query_keys} API key schemes declare query placement, which can expose keys to URL logs."),
                "Use a request header for API credentials and redact credentials in logs."))),
    ];
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    for (id, title, skip, finding) in rules {
        checks.push(outcome(id, title, finding.as_ref(), skip));
        findings.extend(finding);
    }
    Ok(ContractReview {
        operations,
        checks,
        findings,
        truncated,
    })
}

fn advertises_http(value: &Value, swagger: bool) -> bool {
    if swagger {
        return value
            .get("schemes")
            .and_then(Value::as_array)
            .is_some_and(|schemes| schemes.iter().any(|scheme| scheme.as_str() == Some("http")));
    }
    value
        .get("servers")
        .and_then(Value::as_array)
        .is_some_and(|servers| {
            servers.iter().any(|server| {
                server
                    .get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|url| {
                        url.get(..7)
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
                    })
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honors_inheritance_overrides_and_optional_authentication() {
        let review = inspect_contract(
            r#"{
          "openapi":"3.1.0",
          "security":[{"token":[]}],
          "components":{"securitySchemes":{"token":{"type":"apiKey","in":"query"}}},
          "paths":{
            "/inherited":{"get":{}},
            "/optional":{"get":{"security":[{},{"token":[]}]}},
            "/public":{"get":{"security":[]}},
            "/undefined":{"get":{"security":[{"missing":[]}]}}
          }
        }"#,
        )
        .unwrap();
        assert_eq!(
            review
                .operations
                .iter()
                .map(|op| op.authentication.as_str())
                .collect::<Vec<_>>(),
            [
                "Authentication declared",
                "Anonymous access declared",
                "Explicitly public",
                "Undefined security scheme"
            ]
        );
        assert!(review
            .findings
            .iter()
            .any(|finding| finding.check_id == "contract.query_key"));
        assert!(review
            .findings
            .iter()
            .any(|finding| finding.check_id == "contract.scheme_refs"));
    }
}
