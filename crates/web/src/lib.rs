use std::{
    collections::VecDeque,
    convert::Infallible,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{header, uri::Authority, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use include_dir::{include_dir, Dir};
use scanner_core::{
    parse_target, EndpointSource, Phase, Scan, ScanReport, Store, CAPTURE_LIMIT, SOURCE_LIMIT,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::Instant};
use tokio_stream::StreamExt;
use uuid::Uuid;

const MAX_RETAINED: usize = 64;
static UI: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/ui");

struct Scans {
    jobs: Mutex<VecDeque<(Uuid, Arc<Scan>)>>,
    slots: Arc<Semaphore>,
    pace: tokio::sync::Mutex<Instant>,
    password_required: bool,
    store: Option<Store>,
    shutting_down: AtomicBool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanRequest {
    target: String,
    target_port: Option<u16>,
    #[serde(default)]
    authorized: bool,
    #[serde(default)]
    allow_internal: bool,
    source: Option<EndpointSource>,
    capture: Option<String>,
    openapi: Option<String>,
}

#[derive(Serialize)]
struct Started {
    id: Uuid,
}

#[derive(Serialize)]
struct ScanSummary {
    id: Uuid,
    target: String,
    status: &'static str,
    method: Option<String>,
    findings: Option<usize>,
    finished_at: Option<String>,
    validation_status: Option<scanner_core::ValidationStatus>,
}

#[derive(Serialize)]
struct ScanDetail {
    #[serde(flatten)]
    summary: ScanSummary,
    report: Option<Arc<ScanReport>>,
}

#[derive(Serialize)]
struct ApiError {
    error: &'static str,
}

type ErrorResponse = (StatusCode, Json<ApiError>);

fn error(status: StatusCode, message: &'static str) -> ErrorResponse {
    (status, Json(ApiError { error: message }))
}

pub async fn serve(
    listener: TcpListener,
    max_scans: usize,
    password: Option<&str>,
    store: Store,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let jobs = store
        .recent(MAX_RETAINED)
        .await?
        .into_iter()
        .map(|(id, record)| (id, Arc::new(Scan::restore(id, record))))
        .collect();
    let state = state(max_scans, password, Some(store), jobs);
    let shutdown_state = Arc::clone(&state);
    axum::serve(
        listener,
        router(Arc::clone(&state), password).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.await;
        shutdown_state.shutting_down.store(true, Ordering::Release);
        for (_, scan) in shutdown_state
            .jobs
            .lock()
            .expect("scan registry lock")
            .iter()
        {
            scan.stop();
        }
    })
    .await?;
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        state.slots.acquire_many(max_scans.min(MAX_RETAINED) as u32),
    )
    .await;
    Ok(())
}

fn state(
    max_scans: usize,
    password: Option<&str>,
    store: Option<Store>,
    jobs: VecDeque<(Uuid, Arc<Scan>)>,
) -> Arc<Scans> {
    Arc::new(Scans {
        jobs: Mutex::new(jobs),
        slots: Arc::new(Semaphore::new(max_scans.min(MAX_RETAINED))),
        pace: tokio::sync::Mutex::new(Instant::now()),
        password_required: password.is_some_and(|password| !password.is_empty()),
        store,
        shutting_down: AtomicBool::new(false),
    })
}

fn router(state: Arc<Scans>, password: Option<&str>) -> Router {
    let app = Router::new()
        .route("/", get(|| async {
            (
                [(header::CONTENT_SECURITY_POLICY, "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")],
                asset("index.html", "text/html; charset=utf-8"),
            )
        }))
        .route("/app.css", get(|| async { asset("app.css", "text/css; charset=utf-8") }))
        .route("/app.js", get(|| async { asset("app.js", "text/javascript; charset=utf-8") }))
        .route("/api/scans", get(list_scans).post(start_scan))
        .route("/api/scans/{id}", get(scan_detail))
        .route("/api/scans/{id}/events", get(scan_events))
        .route("/api/scans/{id}/stop", post(stop_scan))
        .route("/api/scans/{id}/{file}", get(download_report))
        .layer(DefaultBodyLimit::max(2 * CAPTURE_LIMIT + 6 * SOURCE_LIMIT + 4096))
        .with_state(state);

    match password.filter(|password| !password.is_empty()) {
        Some(password) => {
            let expected: Arc<str> = STANDARD.encode(format!("operator:{password}")).into();
            app.layer(middleware::from_fn_with_state(expected, authenticate))
        }
        None => app,
    }
}

fn asset(path: &str, content_type: &'static str) -> impl IntoResponse {
    let file = UI.get_file(path).expect("UI asset is embedded");
    ([(header::CONTENT_TYPE, content_type)], file.contents())
}

async fn authenticate(State(expected): State<Arc<str>>, request: Request, next: Next) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, credentials)| {
            scheme.eq_ignore_ascii_case("basic")
                && bool::from(
                    expected
                        .as_bytes()
                        .ct_eq(credentials.trim_start_matches(' ').as_bytes()),
                )
        });

    if authorized {
        return next.run(request).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"Local web security scan\", charset=\"UTF-8\"",
        )],
    )
        .into_response()
}

async fn start_scan(
    State(scans): State<Arc<Scans>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Result<Json<ScanRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Started>), ErrorResponse> {
    let Json(body) = body.map_err(|rejection| {
        error(
            rejection.status(),
            "Expected JSON with a target and an authorization flag.",
        )
    })?;
    if !body.authorized {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Confirm that you are authorized to test the target.",
        ));
    }

    if body
        .source
        .as_ref()
        .is_some_and(|source| source.text.len() > SOURCE_LIMIT)
    {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Endpoint source files must be 256 KiB or smaller.",
        ));
    }
    if body
        .capture
        .as_ref()
        .is_some_and(|capture| capture.len() > CAPTURE_LIMIT)
    {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "HAR files must be 2 MiB or smaller.",
        ));
    }
    if body
        .openapi
        .as_ref()
        .is_some_and(|document| document.len() > CAPTURE_LIMIT)
    {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "OpenAPI files must be 2 MiB or smaller.",
        ));
    }
    if body.capture.is_some() && body.openapi.is_some() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Choose either a HAR capture or an OpenAPI document.",
        ));
    }
    let target = parse_target(&body.target, body.target_port)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let local_session = peer.is_some_and(|Extension(ConnectInfo(peer))| peer.ip().is_loopback())
        && headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<Authority>().ok())
            .is_some_and(|authority| {
                let host = authority.host().trim_matches(['[', ']']);
                host.eq_ignore_ascii_case("localhost")
                    || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
    if body.capture.is_none()
        && body.openapi.is_none()
        && body.allow_internal
        && !(local_session || scans.password_required)
    {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Use localhost or enable UI_PASSWORD to audit private targets.",
        ));
    }

    let busy = || {
        error(
            StatusCode::TOO_MANY_REQUESTS,
            "Scan limit reached. Try again after a scan finishes.",
        )
    };
    let permit = Arc::clone(&scans.slots)
        .try_acquire_owned()
        .map_err(|_| busy())?;
    let scan = Arc::new(Scan::new(target.to_string()));
    let id = scan.id;
    {
        let mut jobs = scans.jobs.lock().expect("scan registry lock");
        if scans.shutting_down.load(Ordering::Acquire) {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "The server is shutting down.",
            ));
        }
        if jobs.len() == MAX_RETAINED {
            let completed = jobs
                .iter()
                .position(|(_, job)| job.report().is_some())
                .ok_or_else(busy)?;
            jobs.remove(completed);
        }
        jobs.push_back((id, Arc::clone(&scan)));
    }
    tokio::spawn(async move {
        let _permit = permit;
        if let Some(document) = body.openapi {
            scan.run_contract(&document, scans.store.as_ref()).await;
        } else if let Some(capture) = body.capture {
            scan.run_capture(target, &capture, body.source, scans.store.as_ref())
                .await;
        } else {
            scan.run(
                target,
                body.allow_internal,
                body.source,
                &scans.pace,
                scans.store.as_ref(),
            )
            .await;
        }
    });

    Ok((StatusCode::ACCEPTED, Json(Started { id })))
}

fn get_scan(scans: &Scans, id: Uuid) -> Result<Arc<Scan>, ErrorResponse> {
    scans
        .jobs
        .lock()
        .expect("scan registry lock")
        .iter()
        .find(|(job_id, _)| *job_id == id)
        .map(|(_, scan)| Arc::clone(scan))
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "Scan not found."))
}

fn summarize(id: Uuid, scan: &Scan, report: Option<&ScanReport>) -> ScanSummary {
    ScanSummary {
        id,
        target: scan.target.clone(),
        status: match report {
            Some(report) if report.stopped => "stopped",
            Some(report) if report.error.is_some() => "failed",
            Some(_) => "complete",
            None => "running",
        },
        method: report.map(|report| report.method.clone()),
        findings: report.map(|report| report.findings.len()),
        finished_at: scan.finished_at(),
        validation_status: report.and_then(|report| {
            report
                .validation
                .as_ref()
                .map(|validation| validation.status)
        }),
    }
}

async fn stop_scan(
    State(scans): State<Arc<Scans>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ErrorResponse> {
    get_scan(&scans, id)?.stop();
    Ok(StatusCode::ACCEPTED)
}

async fn list_scans(State(scans): State<Arc<Scans>>) -> Json<Vec<ScanSummary>> {
    Json(
        scans
            .jobs
            .lock()
            .expect("scan registry lock")
            .iter()
            .rev()
            .map(|(id, scan)| summarize(*id, scan, scan.report().as_deref()))
            .collect(),
    )
}

async fn scan_detail(
    State(scans): State<Arc<Scans>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanDetail>, ErrorResponse> {
    let scan = get_scan(&scans, id)?;
    let report = scan.report();
    Ok(Json(ScanDetail {
        summary: summarize(id, &scan, report.as_deref()),
        report,
    }))
}

async fn download_report(
    State(scans): State<Arc<Scans>>,
    Path((id, file)): Path<(Uuid, String)>,
) -> Result<Response, ErrorResponse> {
    let scan = get_scan(&scans, id)?;
    let report = scan
        .report()
        .ok_or_else(|| error(StatusCode::CONFLICT, "The audit is still running."))?;
    let download = scanner_report::render(&file, &report)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "Report format not found."))?;
    Ok((
        [
            (header::CONTENT_DISPOSITION, download.disposition),
            (header::CONTENT_TYPE, download.content_type),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        download.body,
    )
        .into_response())
}

async fn scan_events(
    State(scans): State<Arc<Scans>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ErrorResponse> {
    let scan = get_scan(&scans, id)?;
    let cursor = headers
        .get("last-event-id")
        .map_or(Some(0), |value| value.to_str().ok()?.parse::<usize>().ok())
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid Last-Event-ID."))?;
    let (finished, stream) = scan.events(cursor).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "Last-Event-ID is ahead of the scan.",
        )
    })?;
    if finished {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let stream = stream.map(|event| {
        let mut message = Event::default().id(event.seq.to_string());
        if matches!(event.phase, Phase::Complete) {
            message = message.event("complete");
        }
        Ok::<_, Infallible>(
            message
                .json_data(event.as_ref())
                .expect("scan event serializes"),
        )
    });
    Ok(Sse::new(stream).into_response())
}

#[cfg(test)]
mod tests;
