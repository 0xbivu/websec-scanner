mod capture;
mod store;
mod transport;
mod validation;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub use capture::{CapturedResponse, CAPTURE_LIMIT};
use chrono::{DateTime, Utc};
use reqwest::header::{self, HeaderMap};
use scanner_checks::Finding;
pub use scanner_checks::{ApiOperation, CheckResult};
use scanner_crawler::EndpointInventory;
pub use scanner_crawler::{EndpointSource, SourceKind, SOURCE_LIMIT};
use serde::{Deserialize, Serialize};
pub use store::Store;
use tokio::sync::broadcast;
use tokio_stream::Stream;
use tokio_util::sync::CancellationToken;
pub use transport::parse_target;
use url::Url;
use uuid::Uuid;
pub use validation::{AuditTimings, EvidenceValidation, ValidationStatus};

pub const APP_NAME: &str = "websec-scanner";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Found,
    Warn,
    Error,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Preflight,
    Response,
    Passive,
    Inventory,
    Validation,
    Complete,
}

#[derive(Deserialize, Serialize)]
pub struct ScanEvent {
    pub seq: usize,
    pub ts: DateTime<Utc>,
    pub level: Level,
    pub phase: Phase,
    pub message: String,
    pub data: EventData,
}

#[derive(Deserialize, Serialize)]
pub struct EventData {
    requests_sent: u8,
    findings: usize,
}

#[derive(Deserialize, Serialize)]
pub struct RequestRecord {
    pub url: String,
    pub method: String,
    pub started_at: DateTime<Utc>,
    pub status: Option<u16>,
    #[serde(default)]
    pub elapsed_us: Option<u64>,
}

#[derive(Deserialize, Serialize)]
pub struct ResponseSummary {
    pub url: String,
    pub content_type: String,
    pub header_names: Vec<String>,
    pub body_bytes: usize,
    pub body_note: String,
    #[serde(default)]
    pub parsed_body: bool,
    #[serde(default)]
    pub edge_challenge: bool,
}

#[derive(Deserialize, Serialize)]
pub struct ApiContract {
    pub operations: Vec<ApiOperation>,
    pub truncated: bool,
}

#[derive(Deserialize, Serialize)]
pub struct ScanReport {
    pub target: String,
    pub method: String,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub elapsed_ms: u128,
    pub requests_sent: u8,
    pub findings: Vec<Finding>,
    pub endpoints: EndpointInventory,
    #[serde(default)]
    pub stopped: bool,
    #[serde(default)]
    pub checks: Vec<CheckResult>,
    #[serde(default)]
    pub requests: Vec<RequestRecord>,
    #[serde(default)]
    pub response: Option<ResponseSummary>,
    #[serde(default)]
    pub captured: Vec<CapturedResponse>,
    #[serde(default)]
    pub capture_truncated: bool,
    #[serde(default)]
    pub api_contract: Option<ApiContract>,
    #[serde(default)]
    pub timings: Option<AuditTimings>,
    #[serde(default)]
    pub validation: Option<EvidenceValidation>,
}

#[derive(Deserialize, Serialize)]
pub struct StoredScan {
    pub report: Arc<ScanReport>,
    pub events: Vec<Arc<ScanEvent>>,
}

struct Progress {
    history: Vec<Arc<ScanEvent>>,
    live: Option<broadcast::Sender<Arc<ScanEvent>>>,
    report: Option<Arc<ScanReport>>,
    requests: Vec<RequestRecord>,
    findings: usize,
}

pub struct Scan {
    pub id: Uuid,
    pub target: String,
    stop: CancellationToken,
    progress: Mutex<Progress>,
}

impl Scan {
    pub fn new(target: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            target,
            stop: CancellationToken::new(),
            progress: Mutex::new(Progress {
                history: Vec::new(),
                live: Some(broadcast::channel(128).0),
                report: None,
                requests: Vec::new(),
                findings: 0,
            }),
        }
    }

    pub fn restore(id: Uuid, stored: StoredScan) -> Self {
        Self {
            id,
            target: stored.report.target.clone(),
            stop: CancellationToken::new(),
            progress: Mutex::new(Progress {
                history: stored.events,
                live: None,
                report: Some(stored.report),
                requests: Vec::new(),
                findings: 0,
            }),
        }
    }

    pub async fn run(
        &self,
        target: Url,
        allow_internal: bool,
        source: Option<EndpointSource>,
        pace: &tokio::sync::Mutex<tokio::time::Instant>,
        store: Option<&Store>,
    ) {
        let start = Instant::now();
        self.log(
            Phase::Preflight,
            Level::Info,
            "Validating destination and network scope".into(),
        );
        let response = tokio::select! {
            biased;
            _ = self.stop.cancelled() => Ok(None),
            result = tokio::time::timeout(Duration::from_secs(18), transport::fetch(target.clone(), allow_internal, pace, self, store)) => {
                result.unwrap_or(Err("The audit reached its total request deadline.")).map(Some)
            }
        };
        let fetch_us = elapsed_us(start);
        let mut analysis_url = target;
        let mut summary = None;
        let mut status = None;
        let mut response_headers = None;
        let mut complete_html = None;
        let mut json = None;
        let mut body_us = None;
        let error = match response {
            Ok(Some((url, mut response))) => {
                status = Some(response.status().as_u16());
                analysis_url = url;
                let headers = response.headers().clone();
                let content_type = mime_type(&headers);
                let mut body_bytes = 0;
                let html = is_html(&content_type);
                let body_note = if html || is_json(&content_type) {
                    let encoding_supported = headers
                        .get(header::CONTENT_ENCODING)
                        .is_none_or(|value| value == "identity");
                    if !encoding_supported {
                        "Page analysis skipped because the response used an unsupported encoding."
                    } else {
                        let body_started = Instant::now();
                        let body_result = match tokio::select! {
                            biased;
                            _ = self.stop.cancelled() => None,
                            result = read_body(&mut response) => Some(result),
                        } {
                            Some(Ok(body)) => {
                                body_bytes = body.len();
                                if html {
                                    complete_html =
                                        Some(String::from_utf8_lossy(&body).into_owned());
                                    "HTML document inspected."
                                } else {
                                    json = serde_json::from_slice(&body).ok();
                                    if json.is_some() {
                                        "JSON API response inspected."
                                    } else {
                                        "The response advertised JSON but could not be parsed."
                                    }
                                }
                            }
                            Some(Err(reason)) => reason,
                            None => "The audit was stopped before the response body was read.",
                        };
                        body_us = Some(elapsed_us(body_started));
                        body_result
                    }
                } else {
                    "Body analysis skipped because the response did not advertise HTML or JSON."
                };
                self.log(Phase::Response, Level::Info, body_note.into());
                summary = Some(summarize_response(
                    &analysis_url,
                    &headers,
                    content_type,
                    body_bytes,
                    body_note,
                    complete_html.is_some() || json.is_some(),
                ));
                response_headers = Some(headers);
                None
            }
            Ok(None) => None,
            Err(error) => {
                self.log(Phase::Response, Level::Error, error.into());
                Some(error.to_owned())
            }
        };

        let analysis_started = Instant::now();
        let (source_finding, source_check) = scanner_checks::inspect_source(source.as_ref());
        let (endpoints, page) =
            scanner_crawler::inspect(&analysis_url, complete_html.as_deref(), source);
        self.log(
            Phase::Inventory,
            Level::Info,
            format!(
                "Observed {} same-origin paths and {} forms",
                endpoints.paths.len(),
                endpoints.forms_total
            ),
        );
        let (mut findings, mut checks) = scanner_checks::inspect(
            response_headers.as_ref(),
            analysis_url.scheme() == "https",
            page.as_ref(),
            json.as_ref(),
            status,
            scanner_checks::CapturedMessage::default(),
        );
        findings.extend(source_finding);
        checks.push(source_check);
        for finding in &findings {
            self.log(
                Phase::Passive,
                Level::Found,
                format!(
                    "{} · {}",
                    finding.severity.to_ascii_uppercase(),
                    finding.title
                ),
            );
        }
        let (requests_sent, requests) = {
            let mut progress = self.progress.lock().expect("scan progress lock");
            (
                progress.requests.len() as u8,
                std::mem::take(&mut progress.requests),
            )
        };
        let report = ScanReport {
            target: self.target.clone(),
            method: "GET".into(),
            status,
            error,
            elapsed_ms: start.elapsed().as_millis(),
            requests_sent,
            findings,
            endpoints,
            stopped: self.stop.is_cancelled(),
            checks,
            requests,
            response: summary,
            captured: Vec::new(),
            capture_truncated: false,
            api_contract: None,
            timings: Some(AuditTimings {
                total_us: elapsed_us(start),
                fetch_us: Some(fetch_us),
                body_us,
                analysis_us: elapsed_us(analysis_started),
                validation_us: None,
            }),
            validation: None,
        };
        self.finish(report, store).await;
    }

    pub async fn run_contract(&self, document: &str, store: Option<&Store>) {
        let start = Instant::now();
        self.log(
            Phase::Preflight,
            Level::Info,
            "Reviewing an uploaded OpenAPI contract".into(),
        );
        let (findings, checks, api_contract, error) =
            match scanner_checks::inspect_contract(document) {
                Ok(review) => {
                    self.log(
                        Phase::Inventory,
                        Level::Info,
                        format!(
                            "Reviewed {} declared API operations",
                            review.operations.len()
                        ),
                    );
                    if review.truncated {
                        self.log(
                            Phase::Inventory,
                            Level::Warn,
                            "The review covers the first 250 inline operations.".into(),
                        );
                    }
                    (
                        review.findings,
                        review.checks,
                        Some(ApiContract {
                            operations: review.operations,
                            truncated: review.truncated,
                        }),
                        None,
                    )
                }
                Err(message) => {
                    self.log(Phase::Response, Level::Error, message.into());
                    (Vec::new(), Vec::new(), None, Some(message.into()))
                }
            };
        for finding in &findings {
            self.log(Phase::Passive, Level::Found, finding.title.clone());
        }
        self.finish(
            ScanReport {
                target: self.target.clone(),
                method: "OpenAPI review".into(),
                status: None,
                error,
                elapsed_ms: start.elapsed().as_millis(),
                requests_sent: 0,
                findings,
                checks,
                endpoints: EndpointInventory::default(),
                stopped: self.stop.is_cancelled(),
                requests: Vec::new(),
                response: None,
                captured: Vec::new(),
                capture_truncated: false,
                api_contract,
                timings: Some(AuditTimings::offline(elapsed_us(start))),
                validation: None,
            },
            store,
        )
        .await;
    }

    async fn finish(&self, mut report: ScanReport, store: Option<&Store>) {
        let validation_started = Instant::now();
        let validation = EvidenceValidation::assess(&report);
        if let Some(timings) = &mut report.timings {
            let validation_us = elapsed_us(validation_started);
            timings.validation_us = Some(validation_us);
            timings.total_us += validation_us;
            report.elapsed_ms = u128::from(timings.total_us / 1000);
        }
        self.log(
            Phase::Validation,
            Level::Info,
            format!(
                "{} · {} evaluated · {} skipped",
                validation.status.label(),
                validation.evaluated,
                validation.skipped
            ),
        );
        report.validation = Some(validation);
        report
            .findings
            .sort_by_key(|finding| match finding.severity.as_str() {
                "critical" => 0,
                "high" => 1,
                "medium" => 2,
                "low" => 3,
                _ => 4,
            });
        let report = Arc::new(report);
        let requests_sent = report.requests_sent;
        let count = report.findings.len();
        let message = if report.stopped {
            format!("Audit stopped · {count} findings saved")
        } else if report.error.is_some() {
            "Audit ended with an error".into()
        } else {
            format!("Audit complete · {count} findings")
        };
        let record = {
            let progress = self.progress.lock().expect("scan progress lock");
            let mut events = progress.history.clone();
            events.push(progress.event(
                Phase::Complete,
                Level::Info,
                message.clone(),
                requests_sent,
            ));
            StoredScan { report, events }
        };
        let saved = match store {
            Some(store) => store.save(self.id, &record).await,
            None => Ok(()),
        };

        let mut progress = self.progress.lock().expect("scan progress lock");
        progress.report = Some(record.report);
        if saved.is_err() {
            let event = progress.event(
                Phase::Complete,
                Level::Warn,
                "Audit finished. Download the report now because writing it to disk failed.".into(),
                requests_sent,
            );
            progress.publish(event);
        } else {
            progress.publish(record.events.last().expect("terminal event exists").clone());
        }
        progress.live.take();
    }

    pub fn stop(&self) {
        self.stop.cancel();
    }

    pub fn finished_at(&self) -> Option<String> {
        self.progress
            .lock()
            .expect("scan progress lock")
            .history
            .last()
            .filter(|event| matches!(event.phase, Phase::Complete))
            .map(|event| event.ts.to_rfc3339())
    }

    pub fn report(&self) -> Option<Arc<ScanReport>> {
        self.progress
            .lock()
            .expect("scan progress lock")
            .report
            .clone()
    }

    pub fn events(&self, after: usize) -> Option<(bool, impl Stream<Item = Arc<ScanEvent>>)> {
        let progress = self.progress.lock().expect("scan progress lock");
        let replay = progress.history.get(after..)?.to_vec();
        let live = progress.live.as_ref().map(broadcast::Sender::subscribe);
        let finished = live.is_none() && replay.is_empty();
        Some((
            finished,
            async_stream::stream! {
                for event in replay {
                    yield event;
                }
                if let Some(mut live) = live {
                    while let Ok(event) = live.recv().await {
                        yield event;
                    }
                }
            },
        ))
    }

    async fn record_request(&self, url: &Url, store: Option<&Store>) -> Result<(), &'static str> {
        let record = RequestRecord {
            url: url.to_string(),
            method: "GET".into(),
            started_at: Utc::now(),
            status: None,
            elapsed_us: None,
        };
        if let Some(store) = store {
            store
                .audit_request(self.id, &record)
                .await
                .map_err(|_| "Could not write the request audit log. Check the data directory.")?;
        }
        let mut progress = self.progress.lock().expect("scan progress lock");
        progress.requests.push(record);
        progress.emit(Phase::Response, Level::Info, format!("GET {}", url.path()));
        Ok(())
    }

    fn record_response(&self, status: Option<u16>, elapsed_us: u64) {
        let mut progress = self.progress.lock().expect("scan progress lock");
        if let Some(request) = progress.requests.last_mut() {
            request.status = status;
            request.elapsed_us = Some(elapsed_us);
        }
        if let Some(status) = status {
            progress.emit(
                Phase::Response,
                Level::Info,
                format!("GET returned HTTP {status}"),
            );
        }
    }

    fn log(&self, phase: Phase, level: Level, message: String) {
        self.progress
            .lock()
            .expect("scan progress lock")
            .emit(phase, level, message);
    }
}

fn mime_type(headers: &HeaderMap) -> String {
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if mime.len() <= 100
        && mime
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/+-.".contains(&byte))
    {
        mime
    } else {
        String::new()
    }
}

fn is_html(mime: &str) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml")
}

fn is_json(mime: &str) -> bool {
    !mime.starts_with("application/grpc")
        && (mime == "application/json"
            || mime
                .strip_prefix("application/")
                .is_some_and(|subtype| subtype.ends_with("+json")))
}

fn elapsed_us(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

fn summarize_response(
    url: &Url,
    headers: &HeaderMap,
    content_type: String,
    body_bytes: usize,
    body_note: &str,
    parsed_body: bool,
) -> ResponseSummary {
    let mut header_names: Vec<_> = headers
        .keys()
        .map(|name| name.as_str().to_owned())
        .collect();
    header_names.sort_unstable();
    ResponseSummary {
        url: url.to_string(),
        content_type,
        header_names,
        body_bytes,
        body_note: body_note.into(),
        parsed_body,
        edge_challenge: scanner_checks::edge_challenge(headers),
    }
}

impl Progress {
    fn emit(&mut self, phase: Phase, level: Level, message: String) {
        if matches!(level, Level::Found) {
            self.findings += 1;
        }
        let event = self.event(phase, level, message, self.requests.len() as u8);
        self.publish(event);
    }

    fn event(
        &self,
        phase: Phase,
        level: Level,
        message: String,
        requests_sent: u8,
    ) -> Arc<ScanEvent> {
        Arc::new(ScanEvent {
            seq: self.history.len() + 1,
            ts: Utc::now(),
            level,
            phase,
            message,
            data: EventData {
                requests_sent,
                findings: self.findings,
            },
        })
    }

    fn publish(&mut self, event: Arc<ScanEvent>) {
        self.history.push(Arc::clone(&event));
        if let Some(live) = &self.live {
            let _ = live.send(event);
        }
    }
}

async fn read_body(response: &mut reqwest::Response) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "The response body was incomplete or timed out.")?
    {
        if body.len() + chunk.len() > transport::BODY_LIMIT {
            return Err("The response body exceeded the 1 MiB analysis limit.");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
