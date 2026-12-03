use http::{header, HeaderMap};
use scanner_crawler::PageEvidence;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
pub struct Finding {
    pub check_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: u8,
    pub confidence_label: String,
    pub owasp: String,
    pub cwe: String,
    pub evidence: String,
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub status: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

macro_rules! finding {
    ($id:literal, $title:literal, $severity:literal, $confidence:literal, $owasp:literal, $cwe:literal, $evidence:expr, $remediation:literal) => {
        Finding {
            check_id: $id.into(),
            title: $title.into(),
            severity: $severity.into(),
            confidence: $confidence,
            confidence_label: if $confidence < 50 {
                "tentative".into()
            } else {
                "firm".into()
            },
            owasp: $owasp.into(),
            cwe: $cwe.into(),
            evidence: $evidence.into(),
            remediation: $remediation.into(),
            url: None,
        }
    };
}

mod api;
mod contract;
mod csp;
mod formats;
mod signals;

pub use api::inspect_source;
pub use contract::{inspect_contract, ApiOperation, ContractReview};
pub use formats::CapturedMessage;
pub use signals::edge_challenge;

fn analyze(headers: &HeaderMap, https: bool) -> Vec<Finding> {
    let value = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    };
    let html = value("content-type").split(';').next().is_some_and(|mime| {
        matches!(
            mime.trim().to_ascii_lowercase().as_str(),
            "text/html" | "application/xhtml+xml"
        )
    });
    let mut findings = Vec::new();
    if !https {
        findings.push(finding!(
            "transport.http",
            "Response served over HTTP",
            "medium",
            75,
            "A02:2021",
            "CWE-319",
            "The audited response was received over plain HTTP.",
            "Serve the application over HTTPS and redirect HTTP to HTTPS."
        ));
    } else if !positive_hsts(value("strict-transport-security")) {
        findings.push(finding!(
            "headers.hsts",
            "No positive HSTS max-age observed",
            "low",
            65,
            "A05:2021",
            "CWE-319",
            "Strict-Transport-Security is absent or lacks one valid positive max-age directive.",
            "Set an appropriate Strict-Transport-Security max-age on HTTPS responses."
        ));
    }

    let csp = headers.get_all("content-security-policy");
    let policies = || {
        csp.iter()
            .filter_map(|policy| policy.to_str().ok())
            .filter(|policy| !policy.trim().is_empty())
    };
    if html && policies().next().is_none() {
        findings.push(finding!(
            "headers.csp",
            "Missing Content-Security-Policy header",
            "low",
            65,
            "A05:2021",
            "CWE-693",
            "The HTML response has no Content-Security-Policy header.",
            "Set an enforcing Content-Security-Policy suited to the application."
        ));
    }
    let mut has_ancestor_directive = false;
    let mut restricted_ancestors = false;
    for mut sources in policies()
        .flat_map(|policy| policy.split(','))
        .filter_map(|policy| {
            policy.split(';').find_map(|directive| {
                let mut tokens = directive.split_ascii_whitespace();
                tokens
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors"))
                    .then_some(tokens.peekable())
            })
        })
    {
        has_ancestor_directive = true;
        restricted_ancestors |= sources.peek().is_some()
            && !sources.any(|source| {
                matches!(
                    source.to_ascii_lowercase().as_str(),
                    "*" | "http:" | "https:" | "http://*" | "https://*"
                )
            });
    }
    let frame_header = matches!(
        value("x-frame-options")
            .trim()
            .to_ascii_uppercase()
            .as_str(),
        "DENY" | "SAMEORIGIN"
    );
    let broad_sources = html
        && policies()
            .flat_map(|policy| policy.split([';', ',']))
            .any(|directive| {
                let mut tokens = directive.split_ascii_whitespace();
                matches!(
                    tokens.next(),
                    Some("script-src" | "script-src-elem" | "default-src")
                ) && tokens
                    .clone()
                    .any(|token| matches!(token, "*" | "http:" | "https:" | "'unsafe-eval'"))
            });
    let inline_allowed = html && csp::allows_unrestricted_inline(policies());
    if broad_sources || inline_allowed {
        findings.push(finding!("headers.csp_sources", "Broad script sources in CSP", "low", 45, "A05:2021", "CWE-693",
            if inline_allowed { "The effective enforcing policies allow unrestricted inline scripts or event-handler attributes." }
            else { "A delivered script or default policy contains a wildcard, a broad scheme, or unsafe-eval. Review how the effective policy combines all delivered directives." },
            "Restrict script sources to the application's requirements, use nonces or hashes for necessary inline scripts, and avoid unsafe-eval."));
    }
    if html && !(restricted_ancestors || (!has_ancestor_directive && frame_header)) {
        findings.push(finding!(
            "headers.framing",
            "No recognized framing restriction",
            "low",
            65,
            "A05:2021",
            "CWE-1021",
            "The response lacks a recognized framing restriction after accounting for CSP precedence and broad allowed sources.",
            "Restrict framing with CSP frame-ancestors and use X-Frame-Options where needed."
        ));
    }
    if !value("x-content-type-options")
        .trim()
        .eq_ignore_ascii_case("nosniff")
    {
        findings.push(finding!(
            "headers.nosniff",
            "Missing X-Content-Type-Options nosniff",
            "low",
            65,
            "A05:2021",
            "CWE-693",
            "The response does not specify nosniff in X-Content-Type-Options.",
            "Set X-Content-Type-Options to nosniff and return the correct Content-Type."
        ));
    }
    if html && value("referrer-policy").trim().is_empty() {
        findings.push(finding!(
            "headers.referrer",
            "No explicit Referrer-Policy",
            "info",
            65,
            "A05:2021",
            "CWE-200",
            "The HTML response relies on browser defaults for referrer data.",
            "Set an explicit Referrer-Policy that suits the application."
        ));
    }
    if value("access-control-allow-origin").trim() == "*"
        && value("access-control-allow-credentials").trim() == "true"
    {
        findings.push(finding!("headers.cors", "Inconsistent credentialed CORS headers", "info", 75, "A05:2021", "CWE-942",
            "The response advertises both a wildcard origin and credentialed access. Browsers reject this combination for credentialed requests.",
            "Use a specific allowlisted origin for credentialed CORS requests."));
    }
    if value("access-control-allow-origin").trim() == "null"
        && value("access-control-allow-credentials").trim() == "true"
    {
        findings.push(finding!("headers.cors_null", "Credentialed CORS allows the null origin", "low", 65, "A05:2021", "CWE-942",
            "Access-Control-Allow-Origin is null and Access-Control-Allow-Credentials is true in the observed response.",
            "Use an explicit allowlist of trusted origins for credentialed requests."));
    }
    if headers.contains_key("x-powered-by") || headers.contains_key("x-aspnet-version") {
        findings.push(finding!(
            "headers.platform",
            "Platform disclosure header present",
            "info",
            65,
            "A05:2021",
            "CWE-200",
            "The response includes X-Powered-By or X-AspNet-Version. Header values were omitted.",
            "Remove platform disclosure headers if clients do not need them."
        ));
    }

    let (mut missing_secure, mut missing_http_only, mut missing_same_site) = (0, 0, 0);
    for cookie in headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        let (pair, attributes) = cookie.split_once(';').unwrap_or((cookie, ""));
        if pair
            .split_once('=')
            .is_none_or(|(name, _)| name.trim().is_empty())
        {
            continue;
        }
        let attributes = attributes.split(';').map(str::trim);
        missing_secure += usize::from(
            !attributes
                .clone()
                .any(|attr| attr.eq_ignore_ascii_case("secure")),
        );
        missing_http_only += usize::from(
            !attributes
                .clone()
                .any(|attr| attr.eq_ignore_ascii_case("httponly")),
        );
        missing_same_site += usize::from(!attributes.clone().any(|attr| {
            attr.split_once('=').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("samesite")
                    && matches!(
                        value.trim().to_ascii_lowercase().as_str(),
                        "lax" | "strict" | "none"
                    )
            })
        }));
    }
    if missing_secure > 0 || missing_http_only > 0 || missing_same_site > 0 {
        findings.push(finding!("cookies.attributes", "Review cookie security attributes", "low", 45, "A05:2021", "CWE-614",
            format!("Set-Cookie counts missing Secure ({missing_secure}), HttpOnly ({missing_http_only}), or explicit SameSite ({missing_same_site}). Cookie purposes are unknown."),
            "Apply Secure and an appropriate SameSite policy to sensitive cookies, with HttpOnly when scripts do not need access."));
    }
    findings
}

fn positive_hsts(value: &str) -> bool {
    let mut ages = value.split(';').filter_map(|part| {
        let (name, age) = part.split_once('=').unwrap_or((part, ""));
        name.trim()
            .eq_ignore_ascii_case("max-age")
            .then_some(age.trim())
    });
    let age = ages.next().unwrap_or_default();
    let age = age
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(age);
    age.bytes().all(|byte| byte.is_ascii_digit())
        && age.parse::<u64>().is_ok_and(|age| age > 0)
        && ages.next().is_none()
}

pub fn inspect(
    headers: Option<&HeaderMap>,
    https: bool,
    page: Option<&PageEvidence>,
    json: Option<&serde_json::Value>,
    status: Option<u16>,
    capture: CapturedMessage<'_>,
) -> (Vec<Finding>, Vec<CheckResult>) {
    let mut findings = headers
        .map(|headers| analyze(headers, https))
        .unwrap_or_default();
    if let Some(page) = page {
        if page.mixed_resources > 0 {
            findings.push(finding!("page.mixed", "HTTPS page references HTTP resources", "medium", 65, "A02:2021", "CWE-319",
                format!("{} insecure resource references were observed in the markup. Browser handling depends on resource type and policy.", page.mixed_resources),
                "Serve embedded resources over HTTPS and update their references."));
        }
        if page.missing_integrity > 0 {
            findings.push(finding!("page.integrity", "Third-party assets missing integrity attributes", "info", 65, "A08:2021", "CWE-494",
                format!("{} of {} external script or stylesheet references lack integrity attributes.", page.missing_integrity, page.external_assets),
                "For static third-party assets, consider pinning integrity hashes or serving reviewed copies."));
        }
        if page.insecure_password_forms > 0 {
            findings.push(finding!("forms.password_transport", "Password form uses HTTP", "high", 75, "A02:2021", "CWE-319",
                format!("{} password forms are delivered over HTTP or have an HTTP action in the markup.", page.insecure_password_forms),
                "Serve the form and its submission endpoint over HTTPS."));
        }
        if page.url_password_forms > 0 {
            findings.push(finding!("forms.password_get", "Password form uses GET", "medium", 65, "A02:2021", "CWE-598",
                format!("{} forms with password fields use GET in the markup. Browsers can place submitted values in the URL.", page.url_password_forms),
                "Use POST for credential submissions and keep secrets out of URLs."));
        }
        if page.post_without_token_hint > 0 {
            findings.push(finding!("forms.csrf_hint", "POST forms lack a visible CSRF token field", "info", 35, "A01:2021", "CWE-352",
                format!("{} POST forms have no recognized hidden token field. Server-side or JavaScript protections may still apply.", page.post_without_token_hint),
                "Review CSRF controls for state-changing forms and verify them with the application owner."));
        }
    }
    let has_response = headers.is_some();
    let is_html = headers
        .and_then(|headers| headers.get(header::CONTENT_TYPE))
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let mime = value.split(';').next().unwrap_or_default().trim();
            mime.eq_ignore_ascii_case("text/html")
                || mime.eq_ignore_ascii_case("application/xhtml+xml")
        });
    let has_cookies = headers.is_some_and(|headers| headers.contains_key(header::SET_COOKIE));
    let headers_skip = "No HTTP response headers were available.";
    let html_skip = "The response did not advertise an HTML document.";
    let body_skip = "No complete HTML document was available for this check.";
    let specs = [
        (
            "transport.http",
            "HTTPS transport",
            has_response,
            headers_skip,
        ),
        (
            "headers.hsts",
            "HSTS policy",
            has_response && https,
            "HSTS is evaluated on HTTPS responses.",
        ),
        (
            "headers.csp",
            "Content security policy presence",
            is_html,
            html_skip,
        ),
        (
            "headers.csp_sources",
            "Content security policy source breadth",
            is_html && headers.is_some_and(|h| h.contains_key("content-security-policy")),
            "No HTML response with a CSP header was available.",
        ),
        (
            "headers.framing",
            "Framing restrictions",
            is_html,
            html_skip,
        ),
        (
            "headers.nosniff",
            "MIME sniffing policy",
            has_response,
            headers_skip,
        ),
        ("headers.referrer", "Referrer policy", is_html, html_skip),
        (
            "headers.cors",
            "Wildcard credentialed CORS",
            has_response,
            headers_skip,
        ),
        (
            "headers.cors_null",
            "Null-origin credentialed CORS",
            has_response,
            headers_skip,
        ),
        (
            "headers.platform",
            "Platform disclosure headers",
            has_response,
            headers_skip,
        ),
        (
            "cookies.attributes",
            "Cookie security attributes",
            has_cookies,
            "The response contained no Set-Cookie headers.",
        ),
        (
            "page.mixed",
            "Mixed-content references",
            page.is_some() && https,
            "Requires an HTTPS document with a complete HTML body.",
        ),
        (
            "page.integrity",
            "Subresource integrity",
            page.is_some(),
            body_skip,
        ),
        (
            "forms.password_transport",
            "Password form transport",
            page.is_some(),
            body_skip,
        ),
        (
            "forms.password_get",
            "Password form method",
            page.is_some(),
            body_skip,
        ),
        (
            "forms.csrf_hint",
            "Visible CSRF token fields",
            page.is_some(),
            body_skip,
        ),
    ];
    let mut checks: Vec<_> = specs
        .into_iter()
        .map(|(id, title, applicable, reason)| {
            let finding = findings.iter().find(|finding| finding.check_id == id);
            let (status, detail) = match finding {
                Some(finding) => ("finding", finding.evidence.clone()),
                None if applicable => (
                    "clear",
                    "No indicator observed in the available evidence.".into(),
                ),
                None => ("skipped", reason.into()),
            };
            CheckResult {
                id: id.into(),
                title: title.into(),
                status: status.into(),
                detail,
                category: None,
            }
        })
        .collect();
    api::inspect_body(headers, json, &mut findings, &mut checks);
    formats::inspect(
        headers,
        page.is_some(),
        json,
        capture,
        &mut findings,
        &mut checks,
    );
    checks.extend(signals::inspect(headers, status, page));
    (findings, checks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn broad_frame_ancestors_overrides_x_frame_options() {
        let headers = HeaderMap::from_iter([
            (header::CONTENT_TYPE, HeaderValue::from_static("text/html")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("frame-ancestors https:; frame-ancestors 'none'"),
            ),
        ]);
        assert!(analyze(&headers, true)
            .iter()
            .any(|finding| finding.check_id == "headers.framing"));
        assert!(!positive_hsts("max-age=0; max-age=31536000"));
        assert!(positive_hsts("max-age=31536000; includeSubDomains"));
    }

    #[test]
    fn inspects_html_and_cookie_metadata_without_serializing_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=hidden-value; Path=/"),
        );
        let findings = analyze(&headers, true);
        assert!(findings
            .iter()
            .any(|finding| finding.check_id == "headers.csp"));
        let cookie = findings
            .iter()
            .find(|finding| finding.check_id == "cookies.attributes")
            .unwrap();
        assert!(!cookie.evidence.contains("hidden-value"));

        headers.insert(
            "content-security-policy",
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
        );
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=86400"),
        );
        headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
        headers.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=hidden-value; Secure; HttpOnly; SameSite=Strict"),
        );
        assert!(analyze(&headers, true).is_empty());
    }
}
