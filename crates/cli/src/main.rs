use std::{
    env,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use scanner_core::{
    parse_target, EndpointSource, Scan, ScanReport, SourceKind, Store, APP_NAME, CAPTURE_LIMIT,
    SOURCE_LIMIT,
};
use scanner_report::Severity;
use tokio::{fs::File, io::AsyncReadExt, net::TcpListener, signal, sync::Mutex, time::Instant};

const REPORT_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Parser)]
#[command(name = APP_NAME, version, about = "Run a local web application security audit")]
struct Config {
    /// Port for the web server.
    #[arg(long, env = "PORT", default_value_t = 9000, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,

    /// Maximum concurrent audits.
    #[arg(long, env = "MAX_SCANS", default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=64))]
    max_scans: u8,

    /// Directory for saved reports and request audit logs.
    #[arg(long, global = true, env = "SCAN_DATA_DIR", default_value = "data")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Audit an authorized URL or supplied artifact and write the report to stdout.
    Scan(AuditArgs),

    /// Compare saved JSON reports from the same target and audit mode.
    Compare {
        baseline: PathBuf,
        current: PathBuf,
        /// Exit with status 2 for new or higher-severity findings at or above this level.
        #[arg(long)]
        fail_on: Option<Severity>,
        /// Require evidence for this check ID in the current report. Repeat for multiple checks.
        #[arg(long)]
        require_check: Vec<String>,
    },
}

#[derive(Args)]
struct AuditArgs {
    target: String,
    /// Override the target URL's port.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    target_port: Option<u16>,
    #[arg(long)]
    i_have_authorization: bool,
    #[arg(long)]
    allow_internal: bool,
    /// Review a saved HAR file offline.
    #[arg(long, conflicts_with = "openapi")]
    har: Option<PathBuf>,
    /// Review an OpenAPI or Swagger JSON file offline.
    #[arg(long, conflicts_with = "source")]
    openapi: Option<PathBuf>,
    /// Review additional owned source text or a .txt path list.
    #[arg(long)]
    source: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "json")]
    format: Format,
    /// Exit with status 2 for findings at or above this level.
    #[arg(long)]
    fail_on: Option<Severity>,
    /// Require evidence for this check ID. Repeat for multiple checks.
    #[arg(long)]
    require_check: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Json,
    Html,
    Md,
    Sarif,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let config = Config::parse();
    match config.command {
        Some(Command::Scan(args)) => return audit(args, config.data_dir).await,
        Some(Command::Compare {
            baseline,
            current,
            fail_on,
            require_check,
        }) => {
            return compare_reports(&baseline, &current, fail_on, &require_check).await;
        }
        None => {}
    }

    let password = match env::var("UI_PASSWORD") {
        Ok(password) => Some(password),
        Err(env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context("Read UI_PASSWORD"),
    };
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, config.port))
        .await
        .with_context(|| format!("Could not bind to port {}", config.port))?;
    let store = open_store(config.data_dir).await?;
    println!("{APP_NAME} listening on http://localhost:{}", config.port);
    scanner_web::serve(
        listener,
        config.max_scans.into(),
        password.as_deref(),
        store,
        shutdown(),
    )
    .await?;
    Ok(ExitCode::SUCCESS)
}

async fn audit(args: AuditArgs, directory: PathBuf) -> anyhow::Result<ExitCode> {
    anyhow::ensure!(
        args.i_have_authorization,
        "Confirm permission with --i-have-authorization."
    );
    let url = parse_target(&args.target, args.target_port).map_err(anyhow::Error::msg)?;
    let source = if let Some(path) = &args.source {
        let kind = if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("txt"))
        {
            SourceKind::Paths
        } else {
            SourceKind::Source
        };
        Some(EndpointSource {
            kind,
            text: read_text(path, SOURCE_LIMIT).await?,
        })
    } else {
        None
    };
    let har = load_optional(args.har.as_deref()).await?;
    let openapi = load_optional(args.openapi.as_deref()).await?;
    let store = open_store(directory).await?;
    let scan = Scan::new(url.to_string());
    let pace = Mutex::new(Instant::now());
    let job = async {
        if let Some(document) = openapi {
            scan.run_contract(&document, Some(&store)).await;
        } else if let Some(capture) = har {
            scan.run_capture(url, &capture, source, Some(&store)).await;
        } else {
            scan.run(url, args.allow_internal, source, &pace, Some(&store))
                .await;
        }
    };
    tokio::pin!(job);
    tokio::select! {
        _ = &mut job => {}
        _ = shutdown() => {
            scan.stop();
            job.await;
        }
    }
    let report = scan.report().context("Audit ended without a report")?;
    let filename = match args.format {
        Format::Json => "report.json",
        Format::Html => "report.html",
        Format::Md => "report.md",
        Format::Sarif => "report.sarif",
    };
    println!(
        "{}",
        scanner_report::render(filename, &report)
            .context("Render audit report")?
            .body
    );
    anyhow::ensure!(
        !report.stopped && report.error.is_none(),
        "{}",
        report.error.as_deref().unwrap_or("Audit was stopped.")
    );
    if args.fail_on.is_some() || !args.require_check.is_empty() {
        gate_ready(&report, &args.require_check)?;
    }
    if let Some(threshold) = args.fail_on {
        if report.findings.iter().any(|finding| {
            finding
                .severity
                .parse::<Severity>()
                .is_ok_and(|severity| severity >= threshold)
        }) {
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn compare_reports(
    baseline: &Path,
    current: &Path,
    fail_on: Option<Severity>,
    require_check: &[String],
) -> anyhow::Result<ExitCode> {
    let baseline = scanner_report::read_report(&read_text(baseline, REPORT_LIMIT).await?)
        .context("Read baseline JSON report")?;
    let current = scanner_report::read_report(&read_text(current, REPORT_LIMIT).await?)
        .context("Read current JSON report")?;
    let diff = scanner_report::compare(&baseline, &current).map_err(anyhow::Error::msg)?;
    println!("{}", serde_json::to_string_pretty(&diff)?);
    if fail_on.is_some() || !require_check.is_empty() {
        gate_ready(&current, require_check)?;
    }
    if let Some(threshold) = fail_on {
        if diff
            .added
            .iter()
            .chain(&diff.escalated)
            .any(|finding| finding.severity >= threshold)
        {
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn gate_ready(report: &ScanReport, required_checks: &[String]) -> anyhow::Result<()> {
    if let Some(status @ (300..=599)) = report.status {
        anyhow::bail!("The target returned HTTP {status}. Review the report before treating the audit as a CI pass.");
    }
    if report
        .response
        .as_ref()
        .is_some_and(|response| response.edge_challenge)
        || report
            .captured
            .iter()
            .any(|entry| entry.response.edge_challenge)
    {
        anyhow::bail!(
            "The response was an edge challenge. The CI gate requires an application response."
        );
    }
    let successful = report
        .captured
        .iter()
        .filter(|entry| (200..300).contains(&entry.status));
    anyhow::ensure!(
        report.captured.is_empty() || successful.clone().next().is_some(),
        "The capture contains no successful HTTP responses. The CI gate requires application evidence."
    );
    let missing: Vec<_> = required_checks
        .iter()
        .filter_map(
            |id| match report.checks.iter().find(|check| &check.id == id) {
                Some(check) if check.status == "observed" => None,
                Some(check) if matches!(check.status.as_str(), "finding" | "clear") => {
                    (!report.captured.is_empty()
                        && !id.starts_with("source.")
                        && !successful.clone().any(|entry| {
                            entry.checks.iter().any(|candidate| {
                                &candidate.id == id
                                    && matches!(candidate.status.as_str(), "finding" | "clear")
                            })
                        }))
                    .then(|| format!("{id} (no successful captured response evaluated this check)"))
                }
                Some(check) => Some(format!("{id} ({})", check.detail)),
                None => Some(format!("{id} (absent from this audit mode)")),
            },
        )
        .collect();
    anyhow::ensure!(
        missing.is_empty(),
        "Required checks lack evidence: {}",
        missing.join(", ")
    );
    Ok(())
}

async fn load_optional(path: Option<&Path>) -> anyhow::Result<Option<String>> {
    match path {
        Some(path) => Ok(Some(read_text(path, CAPTURE_LIMIT).await?)),
        None => Ok(None),
    }
}

async fn read_text(path: &Path, limit: usize) -> anyhow::Result<String> {
    let mut contents = String::new();
    File::open(path)
        .await
        .with_context(|| format!("Open {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_string(&mut contents)
        .await
        .with_context(|| format!("Read {} as UTF-8 text", path.display()))?;
    anyhow::ensure!(
        contents.len() <= limit,
        "{} exceeds the {limit}-byte input limit.",
        path.display()
    );
    Ok(contents)
}

async fn open_store(path: PathBuf) -> anyhow::Result<Store> {
    let display = path.display().to_string();
    Store::open(path)
        .await
        .with_context(|| format!("Open audit data directory {display}"))
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("register SIGTERM handler");
        tokio::select! {
            _ = signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    let _ = signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ci_gate_rejects_a_captured_challenge_even_with_a_completed_check() {
        let report = scanner_report::read_report(&json!({
            "target":"https://example.test/", "method":"HAR review", "status":null, "error":null,
            "elapsed_ms":1, "requests_sent":0, "findings":[], "endpoints":{"paths":[],"truncated":false},
            "checks":[{"id":"headers.csp","title":"CSP","status":"clear","detail":"fixture"}],
            "captured":[{"method":"GET","status":200,"url":"https://example.test/","content_type":"text/html",
                "header_names":[],"body_bytes":1,"body_note":"fixture","edge_challenge":true,"checks":[]}]
        }).to_string()).unwrap();
        let error = gate_ready(&report, &["headers.csp".into()]).unwrap_err();
        assert!(error.to_string().contains("edge challenge"));
    }

    fn captured_gate_report(entries: &[(u16, &str)]) -> ScanReport {
        let check =
            |status| json!({"id":"headers.csp","title":"CSP","status":status,"detail":"fixture"});
        let captured: Vec<_> = entries.iter().map(|(status, result)| json!({
            "method":"GET","status":status,"url":"https://example.test/","content_type":"text/html",
            "header_names":[],"body_bytes":1,"body_note":"fixture","checks":[check(*result)],
        })).collect();
        scanner_report::read_report(&json!({
            "target":"https://example.test/", "method":"HAR review", "status":null, "error":null,
            "elapsed_ms":1, "requests_sent":0, "findings":[], "endpoints":{"paths":[],"truncated":false},
            "checks":[check("clear")],"captured":captured,
        }).to_string()).unwrap()
    }

    #[test]
    fn captured_ci_gate_needs_successful_application_evidence() {
        let required = ["headers.csp".into()];
        for status in [302, 403, 429, 503] {
            let error =
                gate_ready(&captured_gate_report(&[(status, "clear")]), &required).unwrap_err();
            assert!(error.to_string().contains("no successful HTTP responses"));
        }
        let mixed = captured_gate_report(&[(200, "skipped"), (429, "clear")]);
        let error = gate_ready(&mixed, &required).unwrap_err();
        assert!(error
            .to_string()
            .contains("no successful captured response evaluated this check"));
        let mixed = captured_gate_report(&[(200, "clear"), (429, "skipped")]);
        assert!(gate_ready(&mixed, &required).is_ok());
    }
}
