use std::collections::{BTreeMap, BTreeSet};

use http::HeaderMap;
use scanner_crawler::PageEvidence;

use super::CheckResult;

const TECHNOLOGY_HEADERS: &[(&str, &str, &str)] = &[
    ("server", "nginx", "nginx"),
    ("server", "apache", "Apache HTTP Server"),
    ("server", "caddy", "Caddy"),
    ("server", "microsoft-iis", "Microsoft IIS"),
    ("server", "cloudflare", "Cloudflare"),
    ("server", "envoy", "Envoy"),
    ("server", "litespeed", "LiteSpeed"),
    ("server", "gunicorn", "Gunicorn"),
    ("server", "uvicorn", "Uvicorn"),
    ("x-powered-by", "express", "Express"),
    ("x-powered-by", "php", "PHP"),
    ("x-powered-by", "asp.net", "ASP.NET"),
    ("x-powered-by", "next.js", "Next.js"),
];

pub(super) fn inspect(
    headers: Option<&HeaderMap>,
    status: Option<u16>,
    page: Option<&PageEvidence>,
) -> Vec<CheckResult> {
    let mut technologies: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    if let Some(page) = page {
        for &(name, evidence) in &page.technology_hints {
            technologies.entry(name).or_default().insert(evidence);
        }
    }
    let mut checks = Vec::new();
    let mut rate = Vec::new();
    let mut edge = Vec::new();
    if status == Some(429) {
        rate.push("HTTP 429");
    }
    if let Some(headers) = headers {
        for &(header, token, technology) in TECHNOLOGY_HEADERS {
            let present = headers
                .get_all(header)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split([',', ';', ' ']))
                .any(|value| {
                    value
                        .split('/')
                        .next()
                        .is_some_and(|value| value.eq_ignore_ascii_case(token))
                });
            if present {
                technologies
                    .entry(technology)
                    .or_default()
                    .insert(match header {
                        "server" => "Recognized product token in Server header",
                        _ => "Recognized product token in X-Powered-By header",
                    });
            }
        }
        for field in [
            "ratelimit",
            "ratelimit-policy",
            "ratelimit-limit",
            "ratelimit-remaining",
            "ratelimit-reset",
            "x-ratelimit-limit",
            "x-ratelimit-remaining",
            "x-ratelimit-reset",
        ] {
            if headers.contains_key(field) {
                rate.push(field);
            }
        }
        if status == Some(429) && headers.contains_key("retry-after") {
            rate.push("Retry-After on HTTP 429");
        }
        if headers.contains_key("cf-ray") {
            technologies
                .entry("Cloudflare")
                .or_default()
                .insert("cf-ray");
            edge.push("Cloudflare edge header");
        }
        if headers.contains_key("x-amz-cf-id") {
            technologies
                .entry("Amazon CloudFront")
                .or_default()
                .insert("x-amz-cf-id");
            edge.push("CloudFront edge header");
        }
        if edge_challenge(headers) {
            edge.push("Cloudflare challenge response");
        }
    }
    checks.push(signal(
        "controls.rate_limit",
        "Rate-limit evidence",
        (!rate.is_empty()).then(|| {
            format!(
                "Observed {}. Limits can vary across endpoints or clients.",
                rate.join(", ")
            )
        }),
        "No HTTP 429 or rate-limit headers in the inspected response. Enforcement remains unknown.",
    ));
    checks.push(signal("controls.edge", "Edge or challenge evidence",
        (!edge.is_empty()).then(|| format!("Observed {}. Edge headers identify delivery infrastructure. An explicit challenge describes this response.", edge.join(", "))),
        "No recognized edge or challenge marker in the inspected response. WAF presence remains unknown."));
    checks.push(signal(
        "tech.stack",
        "Technology hints",
        (!technologies.is_empty())
            .then(|| "Recognized technology hints are listed individually in the report.".into()),
        "The observed headers and HTML contained no recognized technology hints.",
    ));
    for (technology, evidence) in technologies {
        let id = format!("tech.{}", technology.to_ascii_lowercase().replace(' ', "_"));
        let evidence = evidence.into_iter().collect::<Vec<_>>().join(", ");
        let mut check = signal(&id, technology, Some(format!("{evidence}.")), "");
        check.category = Some(
            match technology {
                "Cloudflare" | "Amazon CloudFront" => "CDN or edge",
                "nginx" | "Apache HTTP Server" | "Caddy" | "Microsoft IIS" | "Envoy"
                | "LiteSpeed" | "Gunicorn" | "Uvicorn" => "Server or proxy",
                "PHP" => "Language runtime",
                "WordPress" | "Drupal" | "Joomla!" => "CMS",
                "Hugo" => "Static site generator",
                _ => "Application framework",
            }
            .into(),
        );
        checks.push(check);
    }
    checks
}

pub fn edge_challenge(headers: &HeaderMap) -> bool {
    headers
        .get("cf-mitigated")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("challenge"))
}

fn signal(id: &str, title: &str, evidence: Option<String>, skipped_reason: &str) -> CheckResult {
    CheckResult {
        id: id.into(),
        title: title.into(),
        status: if evidence.is_some() {
            "observed"
        } else {
            "skipped"
        }
        .into(),
        detail: evidence.unwrap_or_else(|| skipped_reason.into()),
        category: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn observations_preserve_evidence_without_collecting_versions_or_quotas() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("nginx/1.23.45"));
        headers.insert("cf-mitigated", HeaderValue::from_static("challenge"));
        headers.insert("ratelimit", HeaderValue::from_static("private-quota-value"));
        let checks = inspect(Some(&headers), Some(429), None);
        for id in ["tech.nginx", "controls.edge", "controls.rate_limit"] {
            assert!(checks
                .iter()
                .any(|check| check.id == id && check.status == "observed"));
        }
        let report = serde_json::to_string(&checks).unwrap();
        assert!(!report.contains("1.23.45"));
        assert!(!report.contains("private-quota-value"));

        let checks = inspect(Some(&HeaderMap::new()), Some(403), None);
        assert!(checks
            .iter()
            .any(|check| check.id == "controls.edge" && check.status == "skipped"));
    }
}
