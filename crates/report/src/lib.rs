use std::fmt::Write;

use scanner_core::{ScanReport, APP_NAME};
use serde_json::json;

mod comparison;
pub use comparison::{compare, read_report, Comparison, Severity};

pub struct Download {
    pub content_type: &'static str,
    pub disposition: &'static str,
    pub body: String,
}

pub fn render(file: &str, report: &ScanReport) -> Option<Download> {
    let (content_type, disposition, body) = match file {
        "report.json" => (
            "application/json",
            "attachment; filename=report.json",
            serde_json::to_string_pretty(report).expect("report serializes"),
        ),
        "report.html" => (
            "text/html; charset=utf-8",
            "attachment; filename=report.html",
            html(report),
        ),
        "report.md" => (
            "text/markdown; charset=utf-8",
            "attachment; filename=report.md",
            markdown(report),
        ),
        "report.sarif" => (
            "application/sarif+json",
            "attachment; filename=report.sarif",
            sarif(report),
        ),
        _ => return None,
    };
    Some(Download {
        content_type,
        disposition,
        body,
    })
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn status(report: &ScanReport) -> String {
    let mut status = if let Some(contract) = &report.api_contract {
        format!("{} declared API operations", contract.operations.len())
    } else if report.method == "HAR review" {
        format!("{} captured responses", report.captured.len())
    } else {
        match report.status {
            Some(status) => format!("HTTP {status}"),
            None => "No HTTP response".into(),
        }
    };
    if report.stopped {
        status.push_str(" · Stopped");
    }
    if let Some(error) = &report.error {
        status.push_str(" · ");
        status.push_str(error);
    }
    status
}

fn validation_lines(report: &ScanReport) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(validation) = &report.validation {
        lines.push(format!("{} · {} request attempts · {} responses inspected · {} bodies parsed · {} evaluated · {} skipped",
            validation.status.label(), report.requests_sent, validation.responses, validation.parsed_bodies, validation.evaluated, validation.skipped));
        lines.extend(validation.reasons.iter().cloned());
    }
    if let Some(timings) = &report.timings {
        for (name, value) in [
            ("Connect and response headers", timings.fetch_us),
            ("Read and parse body", timings.body_us),
            ("Analyze evidence", Some(timings.analysis_us)),
            ("Validate coverage", timings.validation_us),
            ("Total audit time", Some(timings.total_us)),
        ] {
            if let Some(us) = value {
                lines.push(format!("{name} · {:.3} ms", us as f64 / 1000.0));
            }
        }
    }
    lines
}

fn technology_lines(report: &ScanReport) -> impl Iterator<Item = String> + '_ {
    report
        .checks
        .iter()
        .filter(|check| {
            check.id.starts_with("tech.") && check.id != "tech.stack" && check.status == "observed"
        })
        .map(|check| {
            format!(
                "{} · {} · {}",
                check.title,
                check.category.as_deref().unwrap_or("Unclassified"),
                check.detail
            )
        })
}

fn html(report: &ScanReport) -> String {
    let mut out = format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Scan report</title><h1>Scan report</h1><p>{} {} · {} · {} ms</p>",
        report.method, escape(&report.target), escape(&status(report)), report.elapsed_ms
    );
    out.push_str("<h2>Evidence validation</h2><ul>");
    for line in validation_lines(report) {
        write!(out, "<li>{}</li>", escape(&line)).unwrap();
    }
    out.push_str("</ul><h2>Technology stack</h2><ul>");
    for line in technology_lines(report) {
        write!(out, "<li>{}</li>", escape(&line)).unwrap();
    }
    write!(out, "</ul><h2>Findings ({})</h2>", report.findings.len()).unwrap();
    for finding in &report.findings {
        write!(out, "<details><summary>{} · {}</summary><p>{}/100 ({}) · {} · {}</p><p>{}</p><p>{}</p></details>",
            escape(&finding.severity), escape(&finding.title), finding.confidence, escape(&finding.confidence_label),
            escape(&finding.owasp), escape(&finding.cwe), escape(&finding.evidence), escape(&finding.remediation)).unwrap();
        if let Some(url) = &finding.url {
            write!(out, "<p>Response · {}</p>", escape(url)).unwrap();
        }
    }
    out.push_str("<h2>Checks</h2><ul>");
    for check in &report.checks {
        write!(
            out,
            "<li>{} · {} · {}</li>",
            escape(&check.title),
            escape(&check.status),
            escape(&check.detail)
        )
        .unwrap();
    }
    out.push_str("</ul><h2>Response and request history</h2>");
    if let Some(response) = &report.response {
        write!(
            out,
            "<p>{} · {} · {} bytes. {}</p><p>Headers observed · {}</p>",
            escape(&response.url),
            escape(&response.content_type),
            response.body_bytes,
            escape(&response.body_note),
            escape(&response.header_names.join(", "))
        )
        .unwrap();
    }
    out.push_str("<ul>");
    for request in &report.requests {
        let status = request
            .status
            .map_or_else(|| "No response".into(), |status| status.to_string());
        write!(
            out,
            "<li>{} {} · {} · {}</li>",
            escape(&request.method),
            escape(&request.url),
            status,
            request.started_at
        )
        .unwrap();
    }
    out.push_str("</ul>");
    if !report.captured.is_empty() {
        out.push_str("<h2>Captured responses</h2>");
        for entry in &report.captured {
            write!(
                out,
                "<details><summary>{} {} · HTTP {}{}</summary><p>{}</p><ul>",
                escape(&entry.method),
                escape(&entry.response.url),
                entry.status,
                recorded_time(entry.recorded_ms),
                escape(&entry.response.body_note)
            )
            .unwrap();
            for check in &entry.checks {
                write!(
                    out,
                    "<li>{} · {} · {}</li>",
                    escape(&check.title),
                    escape(&check.status),
                    escape(&check.detail)
                )
                .unwrap();
            }
            out.push_str("</ul></details>");
        }
    }
    if report.capture_truncated {
        out.push_str("<p>Capture review capped at 30 distinct responses.</p>");
    }
    if let Some(contract) = &report.api_contract {
        out.push_str("<h2>Declared API operations</h2><ul>");
        for operation in &contract.operations {
            write!(
                out,
                "<li>{} {} · {} · {} undefined schemes</li>",
                escape(&operation.method),
                escape(&operation.path),
                escape(&operation.authentication),
                operation.undefined_schemes
            )
            .unwrap();
        }
        out.push_str("</ul>");
        if contract.truncated {
            out.push_str("<p>Review capped at 250 inline operations.</p>");
        }
    }
    out.push_str("<h2>Endpoint inventory</h2><ul>");
    for path in &report.endpoints.paths {
        write!(out, "<li><code>{}</code></li>", escape(path)).unwrap();
    }
    out.push_str("</ul>");
    if report.endpoints.truncated {
        out.push_str("<p>Inventory capped at 500 paths.</p>");
    }
    write!(out, "<h2>Forms ({})</h2><ul>", report.endpoints.forms_total).unwrap();
    for form in &report.endpoints.forms {
        write!(
            out,
            "<li>{} {} · fields {} · password {} · file upload {} · token hint {}</li>",
            escape(&form.method),
            escape(
                form.action
                    .as_deref()
                    .unwrap_or("Other origin or unresolved action")
            ),
            escape(&form.fields.join(", ")),
            form.password,
            form.uploads_files,
            form.token_hint
        )
        .unwrap();
    }
    out.push_str("</ul>");
    out.push_str("</html>");
    out
}

fn markdown(report: &ScanReport) -> String {
    let mut out = format!(
        "# Scan report\n\n{} {} · {} · {} ms\n",
        report.method,
        escape(&report.target),
        escape(&status(report)),
        report.elapsed_ms
    );
    out.push_str("\n## Evidence validation\n\n");
    for line in validation_lines(report) {
        writeln!(out, "- {}", escape(&line)).unwrap();
    }
    out.push_str("\n## Technology stack\n\n");
    for line in technology_lines(report) {
        writeln!(out, "- {}", escape(&line)).unwrap();
    }
    writeln!(out, "\n## Findings ({})", report.findings.len()).unwrap();
    for finding in &report.findings {
        writeln!(
            out,
            "\n### {} · {}\n\n{}/100 ({}) · {} · {}\n\n{}\n\n{}",
            finding.severity,
            escape(&finding.title),
            finding.confidence,
            finding.confidence_label,
            finding.owasp,
            finding.cwe,
            escape(&finding.evidence),
            escape(&finding.remediation)
        )
        .unwrap();
        if let Some(url) = &finding.url {
            writeln!(out, "\nResponse · {}", escape(url)).unwrap();
        }
    }
    out.push_str("\n## Checks\n\n");
    for check in &report.checks {
        writeln!(
            out,
            "- {} · {} · {}",
            escape(&check.title),
            escape(&check.status),
            escape(&check.detail)
        )
        .unwrap();
    }
    out.push_str("\n## Response and request history\n\n");
    if let Some(response) = &report.response {
        writeln!(
            out,
            "{} · {} · {} bytes. {}\n\nHeaders observed · {}\n",
            escape(&response.url),
            escape(&response.content_type),
            response.body_bytes,
            escape(&response.body_note),
            escape(&response.header_names.join(", "))
        )
        .unwrap();
    }
    for request in &report.requests {
        let status = request
            .status
            .map_or_else(|| "No response".into(), |status| status.to_string());
        writeln!(
            out,
            "- {} {} · {} · {}",
            escape(&request.method),
            escape(&request.url),
            status,
            request.started_at
        )
        .unwrap();
    }
    if !report.captured.is_empty() {
        out.push_str("\n## Captured responses\n");
        for entry in &report.captured {
            writeln!(
                out,
                "\n### {} {} · HTTP {}{}\n\n{}\n",
                escape(&entry.method),
                escape(&entry.response.url),
                entry.status,
                recorded_time(entry.recorded_ms),
                escape(&entry.response.body_note)
            )
            .unwrap();
            for check in &entry.checks {
                writeln!(
                    out,
                    "- {} · {} · {}",
                    escape(&check.title),
                    escape(&check.status),
                    escape(&check.detail)
                )
                .unwrap();
            }
        }
    }
    if report.capture_truncated {
        out.push_str("\nCapture review capped at 30 distinct responses.\n");
    }
    if let Some(contract) = &report.api_contract {
        out.push_str("\n## Declared API operations\n\n");
        for operation in &contract.operations {
            writeln!(
                out,
                "- {} {} · {} · {} undefined schemes",
                escape(&operation.method),
                escape(&operation.path),
                escape(&operation.authentication),
                operation.undefined_schemes
            )
            .unwrap();
        }
        if contract.truncated {
            out.push_str("\nReview capped at 250 inline operations.\n");
        }
    }
    out.push_str("\n## Endpoint inventory\n\n");
    for path in &report.endpoints.paths {
        writeln!(out, "- {}", escape(path)).unwrap();
    }
    if report.endpoints.truncated {
        out.push_str("\nInventory capped at 500 paths.\n");
    }
    writeln!(out, "\n## Forms ({})\n", report.endpoints.forms_total).unwrap();
    for form in &report.endpoints.forms {
        writeln!(
            out,
            "- {} {} · fields {} · password {} · file upload {} · token hint {}",
            escape(&form.method),
            escape(
                form.action
                    .as_deref()
                    .unwrap_or("Other origin or unresolved action")
            ),
            escape(&form.fields.join(", ")),
            form.password,
            form.uploads_files,
            form.token_hint
        )
        .unwrap();
    }
    out
}

fn recorded_time(milliseconds: Option<f64>) -> String {
    milliseconds.map_or_else(String::new, |milliseconds| {
        format!(" · {milliseconds:.1} ms recorded")
    })
}

fn sarif(report: &ScanReport) -> String {
    let results: Vec<_> = report.findings.iter().map(|finding| json!({
        "ruleId": finding.check_id,
        "level": match finding.severity.as_str() { "info" => "note", "high" | "critical" => "error", _ => "warning" },
        "message": { "text": format!("{}. {}", finding.title, finding.evidence) },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": finding.url.as_deref().or_else(|| report.response.as_ref().map(|response| response.url.as_str())).unwrap_or(&report.target) } } }],
        "properties": {
            "confidence": finding.confidence, "owasp": finding.owasp, "cwe": finding.cwe,
            "remediation": finding.remediation,
        },
    })).collect();
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": { "driver": { "name": APP_NAME } },
            "invocations": [{ "executionSuccessful": report.error.is_none() && !report.stopped }],
            "results": results,
            "properties": {
                "target": report.target,
                "method": report.method,
                "status": report.status,
                "error": report.error,
                "requestsSent": report.requests_sent,
                "elapsedMs": report.elapsed_ms as u64,
                "endpoints": report.endpoints,
                "checks": report.checks,
                "requests": report.requests,
                "response": report.response,
                "captured": report.captured,
                "captureTruncated": report.capture_truncated,
                "apiContract": report.api_contract,
                "validation": report.validation,
                "timings": report.timings,
            },
        }],
    })
    .to_string()
}
