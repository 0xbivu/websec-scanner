use serde::{Deserialize, Serialize};

use crate::{is_html, is_json, ScanReport};

#[derive(Deserialize, Serialize)]
pub struct AuditTimings {
    pub total_us: u64,
    pub fetch_us: Option<u64>,
    pub body_us: Option<u64>,
    pub analysis_us: u64,
    #[serde(default)]
    pub validation_us: Option<u64>,
}

impl AuditTimings {
    pub fn offline(analysis_us: u64) -> Self {
        Self {
            total_us: analysis_us,
            fetch_us: None,
            body_us: None,
            analysis_us,
            validation_us: None,
        }
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidationStatus {
    Inspected,
    Limited,
    Failed,
    Stopped,
}

impl ValidationStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Inspected => "Evidence inspected",
            Self::Limited => "Limited evidence",
            Self::Failed => "Evidence unavailable",
            Self::Stopped => "Evidence review stopped",
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct EvidenceValidation {
    pub status: ValidationStatus,
    pub evaluated: usize,
    pub skipped: usize,
    pub responses: usize,
    pub parsed_bodies: usize,
    pub reasons: Vec<String>,
}

impl EvidenceValidation {
    pub fn assess(report: &ScanReport) -> Self {
        let skipped = report
            .checks
            .iter()
            .filter(|check| check.status == "skipped")
            .count();
        let responses = usize::from(report.response.is_some()) + report.captured.len();
        let parsed_bodies = report
            .response
            .iter()
            .filter(|response| response.parsed_body)
            .count()
            + report
                .captured
                .iter()
                .filter(|response| response.response.parsed_body)
                .count();
        let mut reasons = Vec::new();
        if let Some(response) = &report.response {
            if response.edge_challenge {
                reasons.push("The response was an explicit edge challenge. The inspected material came from the challenge response.".into());
            }
            if let Some(status) = report.status.filter(|status| *status >= 300) {
                reasons.push(format!("The audit inspected an HTTP {status} response. Verify that it is the resource you intended to review."));
            }
            if !response.parsed_body {
                reasons.push(response.body_note.clone());
            }
        }
        if report.capture_truncated {
            reasons.push(
                "The capture exceeded the response limit. Later entries were not reviewed.".into(),
            );
        }
        let unavailable_bodies = report
            .captured
            .iter()
            .filter(|entry| {
                let response = &entry.response;
                (is_html(&response.content_type) || is_json(&response.content_type))
                    && !response.parsed_body
            })
            .count();
        if unavailable_bodies > 0 {
            reasons.push(format!("{unavailable_bodies} captured HTML or JSON bodies were unavailable or could not be parsed."));
        }
        let restricted = report
            .captured
            .iter()
            .filter(|entry| entry.response.edge_challenge || entry.status >= 400)
            .count();
        if restricted > 0 {
            reasons.push(format!(
                "{restricted} captured responses were challenges or returned HTTP errors."
            ));
        }
        if let Some(contract) = &report.api_contract {
            if contract.operations.is_empty() {
                reasons.push("The contract contained no reviewable inline operations.".into());
            }
            if contract.truncated {
                reasons.push("The contract exceeded the operation limit. Later operations were not reviewed.".into());
            }
        }
        if report.endpoints.truncated || report.endpoints.forms_total > report.endpoints.forms.len()
        {
            reasons.push("The endpoint or form inventory reached its display limit.".into());
        }
        let status = if report.stopped {
            reasons.push("The audit stopped before all work finished.".into());
            ValidationStatus::Stopped
        } else if let Some(error) = &report.error {
            reasons.push(error.clone());
            ValidationStatus::Failed
        } else if reasons.is_empty() {
            ValidationStatus::Inspected
        } else {
            ValidationStatus::Limited
        };
        Self {
            status,
            evaluated: report.checks.len() - skipped,
            skipped,
            responses,
            parsed_bodies,
            reasons,
        }
    }
}
