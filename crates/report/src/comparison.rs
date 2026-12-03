use std::{collections::BTreeMap, str::FromStr};

use scanner_core::{ApiOperation, CheckResult, ScanReport};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl FromStr for Severity {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err("Expected a severity of info, low, medium, high, or critical."),
        }
    }
}

#[derive(Deserialize)]
struct StoredReport {
    report: ScanReport,
}

pub fn read_report(data: &str) -> Result<ScanReport, serde_json::Error> {
    serde_json::from_str(data).or_else(|download_error| {
        serde_json::from_str::<StoredReport>(data)
            .map(|stored| stored.report)
            .map_err(|_| download_error)
    })
}

#[derive(Serialize)]
pub struct Comparison {
    target: String,
    method: String,
    pub added: Vec<FindingChange>,
    pub escalated: Vec<FindingChange>,
    retained: Vec<FindingChange>,
    cleared: Vec<FindingChange>,
    not_reassessed: Vec<FindingChange>,
}

#[derive(Clone, Serialize)]
pub struct FindingChange {
    check_id: String,
    url: String,
    title: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<OperationLocation>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct OperationLocation {
    method: String,
    path: String,
}

type Findings = BTreeMap<(String, String, Option<OperationLocation>), FindingChange>;

pub fn compare(baseline: &ScanReport, current: &ScanReport) -> Result<Comparison, &'static str> {
    if baseline.target != current.target || baseline.method != current.method {
        return Err("Compare completed reports from the same target URL and audit mode.");
    }
    if [baseline, current]
        .into_iter()
        .any(|report| report.stopped || report.error.is_some())
    {
        return Err("A stopped or failed audit cannot be used for a report comparison.");
    }

    let previous = inventory(baseline)?;
    let latest = inventory(current)?;
    let mut diff = Comparison {
        target: current.target.clone(),
        method: current.method.clone(),
        added: Vec::new(),
        escalated: Vec::new(),
        retained: Vec::new(),
        cleared: Vec::new(),
        not_reassessed: Vec::new(),
    };

    for (identity, old) in &previous {
        match latest.get(identity) {
            Some(new) if new.severity > old.severity => diff.escalated.push(new.clone()),
            Some(new) => diff.retained.push(new.clone()),
            None if reassessed(baseline, current, old) => diff.cleared.push(old.clone()),
            None => diff.not_reassessed.push(old.clone()),
        }
    }
    diff.added.extend(
        latest.into_iter().filter_map(|(identity, finding)| {
            (!previous.contains_key(&identity)).then_some(finding)
        }),
    );
    Ok(diff)
}

fn inventory(report: &ScanReport) -> Result<Findings, &'static str> {
    let mut entries: Findings = BTreeMap::new();
    for finding in &report.findings {
        let url = finding.url.as_deref().unwrap_or_else(|| {
            report
                .response
                .as_ref()
                .map_or(report.target.as_str(), |response| response.url.as_str())
        });
        let severity = finding.severity.parse()?;
        let mut record = |operation: Option<OperationLocation>| {
            let identity = (finding.check_id.clone(), url.to_owned(), operation.clone());
            if entries
                .get(&identity)
                .is_none_or(|other| other.severity < severity)
            {
                entries.insert(
                    identity,
                    FindingChange {
                        check_id: finding.check_id.clone(),
                        url: url.into(),
                        title: finding.title.clone(),
                        severity,
                        operation,
                    },
                );
            }
        };
        if let Some(contract) = report.api_contract.as_ref().filter(|_| {
            matches!(
                finding.check_id.as_str(),
                "contract.security" | "contract.scheme_refs"
            )
        }) {
            for operation in contract
                .operations
                .iter()
                .filter(|operation| operation_matches(&finding.check_id, operation))
            {
                record(Some(OperationLocation {
                    method: operation.method.clone(),
                    path: operation.path.clone(),
                }));
            }
        } else {
            record(None);
        }
    }
    Ok(entries)
}

fn operation_matches(check: &str, operation: &ApiOperation) -> bool {
    match check {
        "contract.security" => matches!(
            operation.authentication.as_str(),
            "Not declared"
                | "Unrecognized security declaration"
                | "Explicitly public"
                | "Anonymous access declared"
        ),
        "contract.scheme_refs" => operation.undefined_schemes > 0,
        _ => false,
    }
}

fn reassessed(baseline: &ScanReport, current: &ScanReport, finding: &FindingChange) -> bool {
    if let Some(location) = &finding.operation {
        return current.api_contract.as_ref().is_some_and(|contract| {
            contract.operations.iter().any(|operation| {
                operation.method == location.method
                    && operation.path == location.path
                    && !operation_matches(&finding.check_id, operation)
            })
        });
    }
    let is_clear = |checks: &[CheckResult]| {
        checks
            .iter()
            .any(|check| check.id == finding.check_id && check.status == "clear")
    };
    if finding.check_id.starts_with("source.") || baseline.method == "OpenAPI review" {
        return is_clear(&current.checks);
    }
    if baseline.method == "HAR review" {
        let mut previous = baseline
            .captured
            .iter()
            .filter(|entry| {
                entry.response.url == finding.url
                    && entry
                        .checks
                        .iter()
                        .any(|check| check.id == finding.check_id && check.status == "finding")
            })
            .peekable();
        return previous.peek().is_some()
            && previous.all(|entry| {
                let mut comparable = current
                    .captured
                    .iter()
                    .filter(|candidate| {
                        candidate.response.url == entry.response.url
                            && candidate.method == entry.method
                            && candidate.status == entry.status
                    })
                    .peekable();
                !entry.response.edge_challenge
                    && comparable.peek().is_some()
                    && comparable.all(|candidate| {
                        !candidate.response.edge_challenge && is_clear(&candidate.checks)
                    })
            });
    }
    baseline.status.is_some()
        && baseline.status == current.status
        && current
            .response
            .as_ref()
            .is_some_and(|response| response.url == finding.url && !response.edge_challenge)
        && is_clear(&current.checks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn finding(id: &str, severity: &str) -> Value {
        json!({"check_id":id, "title":id, "severity":severity, "confidence":65, "confidence_label":"firm",
            "owasp":"A05:2021", "cwe":"CWE-693", "evidence":"fixture", "remediation":"review the setting"})
    }

    fn report(status: u16, checks: &[(&str, &str)], findings: Vec<Value>) -> ScanReport {
        read_report(&json!({
            "target":"https://example.test/", "method":"GET","status":status,"error":null,
            "elapsed_ms":1,"requests_sent":1,"findings":findings,"endpoints":{"paths":[],"truncated":false},
            "checks": checks.iter().map(|(id, status)| json!({"id":id,"title":id,"status":status,"detail":"fixture"})).collect::<Vec<_>>(),
            "response":{"url":"https://example.test/","content_type":"text/html","header_names":[],"body_bytes":0,"body_note":""},
        }).to_string()).unwrap()
    }

    #[test]
    fn reports_new_escalated_and_reassessed_findings() {
        let baseline = report(
            200,
            &[],
            vec![
                finding("headers.old", "medium"),
                finding("headers.worse", "low"),
                finding("headers.unknown", "medium"),
            ],
        );
        let saved = json!({"report": &baseline, "events": []}).to_string();
        let baseline = read_report(&saved).unwrap();
        let current = report(
            200,
            &[("headers.old", "clear"), ("headers.unknown", "skipped")],
            vec![
                finding("headers.worse", "high"),
                finding("headers.new", "medium"),
            ],
        );
        let diff = compare(&baseline, &current).unwrap();
        assert_eq!(diff.added[0].check_id, "headers.new");
        assert_eq!(diff.escalated[0].severity, Severity::High);
        assert_eq!(diff.cleared[0].check_id, "headers.old");
        assert_eq!(diff.not_reassessed[0].check_id, "headers.unknown");

        let blocked = report(429, &[("headers.old", "clear")], vec![]);
        let diff = compare(&baseline, &blocked).unwrap();
        assert!(diff.cleared.is_empty());
        assert_eq!(diff.not_reassessed.len(), 3);

        let mut challenge = report(200, &[("headers.old", "clear")], vec![]);
        challenge.response.as_mut().unwrap().edge_challenge = true;
        let diff = compare(&baseline, &challenge).unwrap();
        assert!(diff.cleared.is_empty());
        assert_eq!(diff.not_reassessed.len(), 3);
    }

    #[test]
    fn finds_newly_public_operations_when_the_same_rule_already_existed() {
        let mut baseline = report(200, &[], vec![finding("contract.security", "info")]);
        baseline.method = "OpenAPI review".into();
        baseline.api_contract = Some(serde_json::from_value(json!({"truncated":false,"operations":[
          {"method":"GET","path":"/health","authentication":"Explicitly public","undefined_schemes":0},
          {"method":"GET","path":"/profile","authentication":"Authentication declared","undefined_schemes":0}
        ]})).unwrap());
        let mut current = read_report(&serde_json::to_string(&baseline).unwrap()).unwrap();
        current.api_contract.as_mut().unwrap().operations[1].authentication =
            "Explicitly public".into();
        let diff = compare(&baseline, &current).unwrap();
        assert_eq!(diff.added.len(), 1);
        let operation = diff.added[0].operation.as_ref().unwrap();
        assert_eq!(operation.path, "/profile");
        assert_eq!(operation.method, "GET");
        assert_eq!(diff.retained.len(), 1);
    }
}
