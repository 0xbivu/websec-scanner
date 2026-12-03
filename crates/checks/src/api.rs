use std::sync::LazyLock;

use http::{header, HeaderMap};
use regex::Regex;
use scanner_crawler::{EndpointSource, SourceKind};
use serde_json::Value;

use super::{CheckResult, Finding};

fn record(
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckResult>,
    id: &str,
    title: &str,
    result: Option<Finding>,
    skipped_reason: Option<&str>,
) {
    checks.push(outcome(id, title, result.as_ref(), skipped_reason));
    findings.extend(result);
}

pub(super) fn outcome(
    id: &str,
    title: &str,
    finding: Option<&Finding>,
    skipped_reason: Option<&str>,
) -> CheckResult {
    let (status, detail) = match (finding, skipped_reason) {
        (Some(finding), _) => ("finding", finding.evidence.clone()),
        (_, Some(reason)) => ("skipped", reason.into()),
        _ => (
            "clear",
            "No indicator observed in the available evidence.".into(),
        ),
    };
    CheckResult {
        id: id.into(),
        title: title.into(),
        status: status.into(),
        detail,
        category: None,
    }
}

pub fn inspect_body(
    headers: Option<&HeaderMap>,
    json: Option<&Value>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckResult>,
) {
    let has_tokens = json.is_some_and(|body| {
        ["access_token", "refresh_token", "id_token"]
            .iter()
            .any(|field| {
                body.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
            })
    });
    let no_store = headers.is_some_and(|headers| {
        headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
    });
    let no_json = json
        .is_none()
        .then_some("No complete JSON response was available.");
    record(findings, checks, "api.token_cache", "Caching of token responses",
        (has_tokens && !no_store).then(|| finding!("api.token_cache", "Token response lacks Cache-Control no-store", "medium", 65, "API8:2023", "CWE-525",
            "The top-level JSON has a nonempty token field and the response has no no-store directive. Token values were omitted.",
            "Send Cache-Control: no-store on responses containing access, refresh, or ID tokens.")),
        no_json.or_else(|| (!has_tokens).then_some("No supported top-level token fields were observed in parsed JSON.")));

    let mut stack_trace = false;
    let mut database_error = false;
    if let Some(body) = json {
        inspect_diagnostics(body, &mut stack_trace, &mut database_error);
    }
    record(
        findings,
        checks,
        "api.stack_trace",
        "Stack trace disclosure",
        stack_trace.then(|| {
            finding!(
                "api.stack_trace",
                "Stack trace exposed in API response",
                "medium",
                65,
                "API8:2023",
                "CWE-209",
                "A recognized stack-trace field contained stack frames. Frame values were omitted.",
                "Return a generic error to API clients and log stack traces on the server."
            )
        }),
        no_json,
    );
    record(findings, checks, "api.database_error", "Database error disclosure",
        database_error.then(|| finding!("api.database_error", "Database diagnostic exposed in API response", "low", 65, "API8:2023", "CWE-209",
            "A JSON error field contained a recognized database diagnostic marker. The message was omitted.",
            "Return a generic error to clients and verify that affected queries use parameter binding.")), no_json);

    let introspection = json.is_some_and(|body| {
        ["/data/__schema", "/data/__type"]
            .iter()
            .any(|path| body.pointer(path).is_some_and(Value::is_object))
    });
    record(findings, checks, "api.graphql_schema", "GraphQL schema metadata",
        introspection.then(|| finding!("api.graphql_schema", "GraphQL schema data present in response", "info", 65, "API8:2023", "CWE-200",
            "The JSON response contains a GraphQL introspection result. The audit does not determine which roles can retrieve it.",
            "Verify that schema visibility matches your intended access policy.")), no_json);

    let observed_methods = headers.filter(|headers| headers.contains_key(header::ALLOW));
    let trace = observed_methods.is_some_and(|headers| {
        headers
            .get_all(header::ALLOW)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|header| header.split(','))
            .any(|method| method.trim() == "TRACE")
    });
    record(
        findings,
        checks,
        "headers.trace",
        "Advertised TRACE method",
        trace.then(|| {
            finding!(
                "headers.trace",
                "TRACE advertised in the Allow header",
                "info",
                45,
                "A05:2021",
                "CWE-749",
                "The observed Allow header lists TRACE. The audit does not invoke that method.",
                "Disable TRACE for this application if it is not needed."
            )
        }),
        observed_methods
            .is_none()
            .then_some("No Allow header was observed."),
    );
}

fn inspect_diagnostics(value: &Value, stack_trace: &mut bool, database_error: &mut bool) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                let key = key.to_ascii_lowercase();
                if matches!(key.as_str(), "stack" | "stacktrace" | "stack_trace") {
                    *stack_trace |= value.as_array().is_some_and(|frames| {
                        frames
                            .iter()
                            .any(|frame| frame.as_str().is_some_and(is_stack_frame))
                    }) || value
                        .as_str()
                        .is_some_and(|text| text.lines().any(is_stack_frame));
                }
                if matches!(key.as_str(), "error" | "message" | "detail" | "errors") {
                    *database_error |= value.as_str().is_some_and(|text| {
                        let text = text.to_ascii_lowercase();
                        text.contains("sqlstate[")
                            || text.contains("sql syntax error")
                            || text.contains("syntax error at or near")
                    });
                }
                inspect_diagnostics(value, stack_trace, database_error);
            }
        }
        Value::Array(values) => {
            for value in values {
                inspect_diagnostics(value, stack_trace, database_error);
            }
        }
        _ => {}
    }
}

fn is_stack_frame(text: &str) -> bool {
    let text = text.trim_start();
    (text.starts_with("at ") && text.contains(':'))
        || (text.starts_with("File \"") && text.contains(", line "))
}

static DOM_FLOW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:\.(?:innerHTML|outerHTML)\s*=\s*|\bdocument\.write\s*\(\s*)(?:window\.)?(?:location\.(?:hash|search|href)|document\.URL)\b").expect("DOM source pattern")
});

pub fn inspect_source(source: Option<&EndpointSource>) -> (Option<Finding>, CheckResult) {
    let text = source.filter(|source| matches!(source.kind, SourceKind::Source));
    let direct_assignment = text.is_some_and(|source| {
        source
            .text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .any(|line| DOM_FLOW.is_match(line))
    });
    let finding = direct_assignment.then(|| finding!("source.dom_flow", "Review direct URL reads in HTML-writing code", "low", 45, "A03:2021", "CWE-79",
        "Supplied source text contains a direct URL-property read in an HTML-writing expression. This text check does not establish browser execution.",
        "Review the expression and render untrusted text with textContent or a vetted sanitizer."));
    let check = outcome(
        "source.dom_flow",
        "DOM HTML-writing patterns in supplied source",
        finding.as_ref(),
        text.is_none()
            .then_some("Upload owned JavaScript or HTML source to evaluate direct DOM patterns."),
    );
    (finding, check)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diagnostics_keep_values_out_of_evidence() {
        let json = json!({"access_token":"private-value", "error":{"message":"SQLSTATE[00000]: internal details","stackTrace":["    at run (handler.js:2:3)"]}});
        let mut findings = Vec::new();
        let mut checks = Vec::new();
        inspect_body(
            Some(&HeaderMap::new()),
            Some(&json),
            &mut findings,
            &mut checks,
        );
        for id in ["api.token_cache", "api.stack_trace", "api.database_error"] {
            assert!(findings.iter().any(|finding| finding.check_id == id));
        }
        let output = serde_json::to_string(&findings).unwrap();
        assert!(!output.contains("private-value"));
        assert!(!output.contains("handler.js"));
        assert!(!output.contains("internal details"));
    }

    #[test]
    fn source_review_distinguishes_text_from_html_writes() {
        for (text, expected) in [
            ("output.innerHTML = window.location.hash;", true),
            ("output.textContent = window.location.hash;", false),
            ("output.innerHTML = sanitize(window.location.hash);", false),
        ] {
            let source = EndpointSource {
                kind: SourceKind::Source,
                text: text.into(),
            };
            assert_eq!(inspect_source(Some(&source)).0.is_some(), expected);
        }
    }
}
