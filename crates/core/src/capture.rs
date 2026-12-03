use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{DefaultHasher, Hash, Hasher},
    time::Instant,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use scanner_checks::CheckResult;
use scanner_crawler::EndpointInventory;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    elapsed_us, is_html, is_json, mime_type, summarize_response, AuditTimings, EndpointSource,
    Level, Phase, ResponseSummary, Scan, ScanReport, Store,
};

pub const CAPTURE_LIMIT: usize = 2 * 1024 * 1024;
const MAX_RESPONSES: usize = 30;

#[derive(Deserialize, Serialize)]
pub struct CapturedResponse {
    pub method: String,
    pub status: u16,
    #[serde(flatten)]
    pub response: ResponseSummary,
    pub checks: Vec<CheckResult>,
    #[serde(default)]
    pub recorded_ms: Option<f64>,
}

#[derive(Deserialize)]
struct Har {
    log: HarLog,
}

#[derive(Deserialize)]
struct HarLog {
    entries: Vec<HarEntry>,
}

#[derive(Deserialize)]
struct HarEntry {
    request: HarRequest,
    response: HarResponse,
    time: Option<f64>,
}

#[derive(Deserialize)]
struct HarRequest {
    url: String,
    method: String,
    #[serde(default)]
    headers: Vec<HarHeader>,
    #[serde(rename = "postData")]
    post_data: Option<HarPostData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarPostData {
    mime_type: Option<String>,
}

#[derive(Deserialize)]
struct HarResponse {
    status: u16,
    #[serde(default)]
    headers: Vec<HarHeader>,
    #[serde(default)]
    content: HarContent,
}

#[derive(Deserialize, Hash)]
struct HarHeader {
    name: String,
    value: String,
}

#[derive(Default, Deserialize, Hash)]
#[serde(rename_all = "camelCase")]
struct HarContent {
    mime_type: Option<String>,
    text: Option<String>,
    encoding: Option<String>,
}

impl Scan {
    pub async fn run_capture(
        &self,
        target: Url,
        capture: &str,
        source: Option<EndpointSource>,
        store: Option<&Store>,
    ) {
        let start = Instant::now();
        self.log(
            Phase::Preflight,
            Level::Info,
            "Reviewing a saved HTTP archive".into(),
        );
        let (source_finding, source_check) = scanner_checks::inspect_source(source.as_ref());
        let (mut endpoints, _) = scanner_crawler::inspect(&target, None, source);
        let mut captured = Vec::new();
        let mut checks = Vec::new();
        let mut findings = Vec::new();
        let mut capture_truncated = false;
        let error = match serde_json::from_str::<Har>(capture) {
            Err(_) => Some("This file is not a valid HAR capture.".to_owned()),
            Ok(archive) => {
                let mut seen = BTreeSet::new();
                for entry in archive.log.entries {
                    if self.stop.is_cancelled() {
                        break;
                    }
                    let Some(mut url) = Url::parse(&entry.request.url).ok().filter(|url| {
                        url.origin() == target.origin()
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.path().len() <= 512
                    }) else {
                        continue;
                    };
                    let method = entry.request.method;
                    let status = entry.response.status;
                    if !(100..=599).contains(&status)
                        || method.len() > 16
                        || reqwest::Method::from_bytes(method.as_bytes()).is_err()
                    {
                        continue;
                    }
                    url.set_fragment(None);
                    url.set_query(None);
                    let request_content_type = header_value(&entry.request.headers, "content-type")
                        .or_else(|| {
                            entry
                                .request
                                .post_data
                                .as_ref()
                                .and_then(|data| data.mime_type.as_deref())
                        });
                    let authorization = header_value(&entry.request.headers, "authorization");
                    let base64_body = entry.response.content.encoding.as_deref() == Some("base64");
                    let mut evidence = DefaultHasher::new();
                    entry.response.headers.hash(&mut evidence);
                    entry.response.content.hash(&mut evidence);
                    request_content_type.hash(&mut evidence);
                    authorization.hash(&mut evidence);
                    if !seen.insert((method.clone(), url.to_string(), status, evidence.finish())) {
                        continue;
                    }
                    if captured.len() == MAX_RESPONSES {
                        capture_truncated = true;
                        break;
                    }

                    let mut headers = HeaderMap::new();
                    for field in entry.response.headers {
                        if let (Ok(name), Ok(value)) = (
                            HeaderName::from_bytes(field.name.as_bytes()),
                            HeaderValue::from_str(&field.value),
                        ) {
                            headers.append(name, value);
                        }
                    }
                    if !headers.contains_key(CONTENT_TYPE) {
                        if let Some(mime) = &entry.response.content.mime_type {
                            if let Ok(value) = HeaderValue::from_str(mime) {
                                headers.insert(CONTENT_TYPE, value);
                            }
                        }
                    }
                    let content_type = mime_type(&headers);
                    let html = is_html(&content_type);
                    let json_type = is_json(&content_type);
                    let body = if html || json_type {
                        captured_text(entry.response.content)
                    } else {
                        None
                    };
                    let json = if json_type {
                        body.as_deref()
                            .and_then(|text| serde_json::from_str(text).ok())
                    } else {
                        None
                    };
                    let (mut inventory, page) =
                        scanner_crawler::inspect(&url, body.as_deref().filter(|_| html), None);
                    inventory.paths.push(url.path().to_owned());
                    merge_inventory(&mut endpoints, inventory);
                    let (mut issues, results) = scanner_checks::inspect(
                        Some(&headers),
                        url.scheme() == "https",
                        page.as_ref(),
                        json.as_ref(),
                        Some(status),
                        scanner_checks::CapturedMessage {
                            content_type: request_content_type,
                            authorization,
                            base64_body,
                        },
                    );
                    for finding in &mut issues {
                        finding.url = Some(url.to_string());
                    }
                    self.log(
                        Phase::Response,
                        Level::Info,
                        format!("Reviewed captured {method} {} ({status})", url.path()),
                    );
                    let body_bytes = body.as_ref().map_or(0, String::len);
                    let body_note = if html && body.is_some() {
                        "Captured HTML document inspected."
                    } else if json.is_some() {
                        "Captured JSON API response inspected."
                    } else {
                        "No complete supported HTML or JSON body was included in the capture."
                    };
                    captured.push(CapturedResponse {
                        method,
                        status,
                        response: summarize_response(
                            &url,
                            &headers,
                            content_type,
                            body_bytes,
                            body_note,
                            (html && body.is_some()) || json.is_some(),
                        ),
                        checks: results,
                        recorded_ms: entry
                            .time
                            .filter(|value| value.is_finite() && *value >= 0.0),
                    });
                    findings.extend(issues);
                    tokio::task::yield_now().await;
                }
                checks = aggregate_checks(&captured);
                if captured.is_empty() && !self.stop.is_cancelled() {
                    Some(
                        "The capture contains no usable responses for the specified origin."
                            .to_owned(),
                    )
                } else {
                    None
                }
            }
        };
        findings.extend(source_finding);
        checks.push(source_check);
        if let Some(error) = &error {
            self.log(Phase::Response, Level::Error, error.clone());
        }
        if capture_truncated {
            self.log(
                Phase::Response,
                Level::Warn,
                "The report covers the first 30 distinct in-scope responses.".into(),
            );
        }
        {
            let mut progress = self.progress.lock().expect("scan progress lock");
            progress.findings = findings.len();
        }
        self.log(
            Phase::Inventory,
            Level::Info,
            format!(
                "Reviewed {} captured responses and observed {} paths",
                captured.len(),
                endpoints.paths.len()
            ),
        );
        self.finish(
            ScanReport {
                target: self.target.clone(),
                method: "HAR review".into(),
                status: None,
                error,
                elapsed_ms: start.elapsed().as_millis(),
                requests_sent: 0,
                findings,
                endpoints,
                stopped: self.stop.is_cancelled(),
                checks,
                requests: Vec::new(),
                response: None,
                captured,
                capture_truncated,
                api_contract: None,
                timings: Some(AuditTimings::offline(elapsed_us(start))),
                validation: None,
            },
            store,
        )
        .await;
    }
}

fn header_value<'a>(headers: &'a [HarHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

fn captured_text(content: HarContent) -> Option<String> {
    let text = content.text?;
    let limit = crate::transport::BODY_LIMIT;
    match content.encoding.as_deref() {
        None | Some("") if text.len() <= limit => Some(text),
        Some("base64") if text.len() <= 4 * limit.div_ceil(3) => {
            let decoded = STANDARD.decode(text).ok()?;
            (decoded.len() <= limit).then(|| String::from_utf8_lossy(&decoded).into_owned())
        }
        _ => None,
    }
}

fn merge_inventory(current: &mut EndpointInventory, addition: EndpointInventory) {
    let mut paths: BTreeSet<_> = std::mem::take(&mut current.paths).into_iter().collect();
    paths.extend(addition.paths);
    current.truncated |= addition.truncated || paths.len() > 500;
    current.paths = paths.into_iter().take(500).collect();
    current.forms_total += addition.forms_total;
    current
        .forms
        .extend(addition.forms.into_iter().take(200 - current.forms.len()));
}

#[derive(Default)]
struct CheckTally<'a> {
    title: &'a str,
    category: Option<&'a str>,
    evaluated: usize,
    observed: usize,
    findings: usize,
    skipped_reasons: BTreeSet<&'a str>,
    observations: BTreeSet<&'a str>,
}

fn aggregate_checks(captured: &[CapturedResponse]) -> Vec<CheckResult> {
    let mut tallies: BTreeMap<&str, CheckTally<'_>> = BTreeMap::new();
    for response in captured {
        for check in &response.checks {
            let tally = tallies.entry(&check.id).or_insert_with(|| CheckTally {
                title: &check.title,
                category: check.category.as_deref(),
                ..CheckTally::default()
            });
            match check.status.as_str() {
                "skipped" => {
                    tally.skipped_reasons.insert(&check.detail);
                }
                "observed" => {
                    tally.evaluated += 1;
                    tally.observed += 1;
                    tally.observations.insert(&check.detail);
                }
                _ => {
                    tally.evaluated += 1;
                    tally.findings += usize::from(check.status == "finding");
                }
            }
        }
    }
    tallies
        .into_iter()
        .map(|(id, tally)| {
            let skipped = captured.len() - tally.evaluated;
            let title = tally.title;
            let category = tally.category;
            let (status, detail) = match tally {
                tally if tally.findings > 0 => (
                    "finding",
                    format!(
                        "{} responses with matching evidence · {} evaluated · {skipped} skipped",
                        tally.findings, tally.evaluated
                    ),
                ),
                tally if tally.observed > 0 => (
                    "observed",
                    format!(
                        "{} responses with evidence · {}",
                        tally.observed,
                        tally.observations.into_iter().collect::<Vec<_>>().join(" ")
                    ),
                ),
                tally if tally.evaluated > 0 => (
                    "clear",
                    format!("{} evaluated · {skipped} skipped", tally.evaluated),
                ),
                tally => (
                    "skipped",
                    tally
                        .skipped_reasons
                        .into_iter()
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            };
            CheckResult {
                id: id.into(),
                title: title.into(),
                status: status.into(),
                detail,
                category: category.map(str::to_owned),
            }
        })
        .collect()
}
