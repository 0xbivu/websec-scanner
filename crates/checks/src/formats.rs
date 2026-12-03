use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{header, HeaderMap};
use serde_json::Value;

use super::{api::outcome, CheckResult, Finding};

#[derive(Default)]
pub struct CapturedMessage<'a> {
    pub content_type: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub base64_body: bool,
}

pub(super) fn inspect(
    headers: Option<&HeaderMap>,
    html_parsed: bool,
    json: Option<&Value>,
    capture: CapturedMessage<'_>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckResult>,
) {
    let mime = headers
        .and_then(|headers| headers.get(header::CONTENT_TYPE))
        .and_then(|value| value.to_str().ok());
    checks.push(observation(
        "format.response",
        "Response body format",
        mime.map(|mime| {
            let format = media_family(mime);
            let inspection = if html_parsed || json.is_some() {
                "The body was inspected."
            } else {
                "Coverage is limited to observed metadata for this response."
            };
            format!("Declared {format}. {inspection}")
        }),
        "No response Content-Type was available.",
    ));
    if let Some(mime) = capture.content_type {
        checks.push(observation(
            "format.request",
            "Captured request body format",
            Some(format!(
                "Declared {}. Request body values were omitted.",
                media_family(mime)
            )),
            "",
        ));
    }
    if capture.base64_body {
        checks.push(observation("format.capture_encoding", "HAR body encoding",
            Some("The capture declares Base64 for the response body. HTML and JSON are decoded when a complete body is available.".into()), ""));
    }

    let request_auth = capture.authorization.and_then(auth_scheme);
    let challenge = headers
        .and_then(|headers| headers.get(header::WWW_AUTHENTICATE))
        .and_then(|value| value.to_str().ok())
        .and_then(auth_scheme);
    let mut schemes = Vec::new();
    if let Some((name, _)) = request_auth {
        schemes.push(format!("Captured request uses {name}"));
    }
    if let Some((name, _)) = challenge {
        schemes.push(format!("Response advertises a {name} challenge"));
    }
    checks.push(observation("auth.scheme", "HTTP authorization evidence",
        (!schemes.is_empty()).then(|| format!("{}. Credential values were omitted.", schemes.join(". "))),
        "No supported authorization scheme was observed. Sanitized captures may omit credential headers."));

    let mut formats = BTreeSet::new();
    let mut jwt = false;
    let mut unsigned = false;
    let mut missing_expiry = false;
    let mut expiry_evaluated = false;
    let mut review = |value: &str, expect_expiry: bool| match read_token_shape(value) {
        TokenShape::Unknown => {
            formats.insert("Opaque or unrecognized token".to_owned());
        }
        TokenShape::Encrypted => {
            formats.insert("Compact JWE-shaped token".to_owned());
        }
        TokenShape::Jwt {
            algorithm,
            has_expiry,
        } => {
            jwt = true;
            unsigned |= algorithm == "none";
            expiry_evaluated |= expect_expiry;
            missing_expiry |= expect_expiry && !has_expiry;
            formats.insert(format!(
                "Compact JWT-shaped token with declared alg {algorithm}"
            ));
        }
    };
    if let Some(("Bearer" | "DPoP", Some(value))) = request_auth {
        review(value, true);
    }
    if let Some(body) = json {
        for name in ["access_token", "id_token", "refresh_token"] {
            if let Some(value) = body
                .get(name)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                review(value, name != "refresh_token");
            }
        }
        if body
            .get("id_token")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
        {
            checks.push(observation("auth.flow", "Identity-token response", Some(
                "The JSON response contains an id_token field consistent with an OpenID Connect token response. Flow enforcement remains unverified.".into()), ""));
        } else if body
            .get("token_type")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("bearer"))
            && body
                .get("access_token")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        {
            checks.push(observation("auth.flow", "Bearer-token response", Some(
                "The JSON response declares a Bearer token and contains an access_token field. Issuer and flow enforcement remain unverified.".into()), ""));
        }
    }
    checks.push(observation("auth.token_format", "Observed token formats",
        (!formats.is_empty()).then(|| format!("{}. Shape and protected metadata only. Token values and claim values were omitted.",
            formats.into_iter().collect::<Vec<_>>().join("; "))),
        "No bearer, DPoP, or supported JSON token field was available."));

    let unsigned_finding = unsigned.then(|| finding!("auth.jwt_unsigned", "JWT-shaped value declares an unsecured algorithm", "medium", 45, "API2:2023", "CWE-345",
        "A compact JWT-shaped value declares alg none. This describes the token metadata. Acceptance by the application remains unverified.",
        "Review the issuer and enforce a known signing algorithm and signature verification for trusted tokens."));
    let expiry_finding = missing_expiry.then(|| finding!("auth.jwt_expiry", "JWT-shaped token lacks a numeric expiration", "low", 45, "API2:2023", "CWE-613",
        "A decoded access, identity, or presented JWT-shaped token contained no numeric exp claim. Claim values were omitted.",
        "Review the token policy and enforce an expiry where appropriate."));
    let skip = (!jwt).then_some("No readable JWT claims were available for this check.");
    checks.push(outcome(
        "auth.jwt_unsigned",
        "JWT algorithm metadata",
        unsigned_finding.as_ref(),
        skip,
    ));
    checks.push(outcome(
        "auth.jwt_expiry",
        "JWT expiration metadata",
        expiry_finding.as_ref(),
        (!expiry_evaluated).then_some(
            "No readable access, identity, or presented JWT-shaped claims were available.",
        ),
    ));
    findings.extend(unsigned_finding);
    findings.extend(expiry_finding);
}

fn observation(id: &str, title: &str, detail: Option<String>, skipped: &str) -> CheckResult {
    CheckResult {
        id: id.into(),
        title: title.into(),
        status: if detail.is_some() {
            "observed"
        } else {
            "skipped"
        }
        .into(),
        detail: detail.unwrap_or_else(|| skipped.into()),
        category: None,
    }
}

fn media_family(value: &str) -> &'static str {
    let mime = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "text/html" | "application/xhtml+xml" => "HTML",
        "application/graphql-response+json" | "application/graphql" => "GraphQL over HTTP",
        "application/json" => "JSON",
        "application/soap+xml" => "SOAP XML",
        "application/xml" | "text/xml" => "XML",
        "application/grpc" | "application/grpc+proto" | "application/grpc+json" => "gRPC",
        "application/grpc-web"
        | "application/grpc-web+proto"
        | "application/grpc-web+json"
        | "application/grpc-web-text"
        | "application/grpc-web-text+proto"
        | "application/grpc-web-text+json" => "gRPC-Web",
        "application/x-www-form-urlencoded" => "URL-encoded form",
        "multipart/form-data" => "multipart form",
        "text/event-stream" => "server-sent events",
        "application/x-ndjson" => "newline-delimited JSON",
        "application/x-protobuf" | "application/protobuf" => "Protocol Buffers",
        value if value.starts_with("application/") && value.ends_with("+json") => {
            "JSON-based media type"
        }
        value if value.ends_with("+xml") => "XML-based media type",
        _ => "other media type",
    }
}

fn auth_scheme(value: &str) -> Option<(&'static str, Option<&str>)> {
    let value = value.trim();
    let (scheme, credential) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
    ["Bearer", "DPoP", "Basic", "Digest", "Negotiate"]
        .into_iter()
        .find(|name| name.eq_ignore_ascii_case(scheme))
        .map(|name| {
            (
                name,
                Some(credential.trim()).filter(|value| !value.is_empty()),
            )
        })
}

enum TokenShape {
    Unknown,
    Encrypted,
    Jwt {
        algorithm: &'static str,
        has_expiry: bool,
    },
}

fn read_token_shape(value: &str) -> TokenShape {
    if value.len() > 16 * 1024 {
        return TokenShape::Unknown;
    }
    let parts: Vec<_> = value.split('.').take(6).collect();
    let [protected, rest @ ..] = parts.as_slice() else {
        return TokenShape::Unknown;
    };
    if !matches!(rest.len(), 2 | 4)
        || parts.iter().any(|part| {
            !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
    {
        return TokenShape::Unknown;
    }
    let Some(header) = decode_object(protected) else {
        return TokenShape::Unknown;
    };
    if rest.len() == 4 {
        return if header.get("enc").and_then(Value::as_str).is_some()
            && header.get("alg").and_then(Value::as_str).is_some()
        {
            TokenShape::Encrypted
        } else {
            TokenShape::Unknown
        };
    }
    let Some(algorithm) = header.get("alg").and_then(Value::as_str) else {
        return TokenShape::Unknown;
    };
    let Some(claims) = decode_object(rest[0]) else {
        return TokenShape::Unknown;
    };
    let algorithm = [
        "none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        "ES256", "ES384", "ES512", "EdDSA", "Ed25519",
    ]
    .into_iter()
    .find(|known| *known == algorithm)
    .unwrap_or("unrecognized");
    TokenShape::Jwt {
        algorithm,
        has_expiry: claims.get("exp").is_some_and(Value::is_number),
    }
}

fn decode_object(value: &str) -> Option<Value> {
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn token_metadata_excludes_values_and_claims() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"fixture-principal","exp":42}"#);
        let token = format!("{header}.{claims}.fixtureSignature");
        let auth = format!("Bearer {token}");
        let body = json!({"refresh_token": "fixture-opaque-value", "id_token": token});
        let mut findings = Vec::new();
        let mut checks = Vec::new();
        inspect(
            None,
            false,
            Some(&body),
            CapturedMessage {
                authorization: Some(&auth),
                content_type: Some("application/x-www-form-urlencoded; charset=utf-8"),
                base64_body: true,
            },
            &mut findings,
            &mut checks,
        );
        let text = serde_json::to_string(&checks).unwrap();
        assert!(text.contains("RS256"));
        assert!(text.contains("Opaque or unrecognized token"));
        assert!(text.contains("URL-encoded form"));
        assert!(text.contains("id_token field"));
        assert!(!text.contains("fixture-principal"));
        assert!(!text.contains("fixture-opaque-value"));
        assert!(!text.contains(&claims));
        assert!(findings.is_empty());
    }
}
