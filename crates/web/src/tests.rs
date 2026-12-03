use super::*;
use axum::body::{to_bytes, Body};
use serde_json::{json, Value};
use std::sync::atomic::AtomicUsize;
use tower::ServiceExt;

fn app(store: Option<Store>, password: Option<&str>) -> Router {
    router(state(2, password, store, VecDeque::new()), password).layer(Extension(ConnectInfo(
        "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
    )))
}

async fn send(app: &Router, request: Request) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn get_response(app: &Router, path: &str) -> Response {
    send(app, Request::get(path).body(Body::empty()).unwrap()).await
}

async fn submit(app: &Router, body: Value) -> Response {
    send(
        app,
        Request::post("/api/scans")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::HOST, "localhost:9000")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn text(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn start(app: &Router, body: Value) -> String {
    let response = submit(app, body).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    serde_json::from_str::<Value>(&text(response).await).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn read_events(app: &Router, id: &str, cursor: usize) -> String {
    let response = send(
        app,
        Request::get(format!("/api/scans/{id}/events"))
            .header("last-event-id", cursor.to_string())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    text(response).await
}

#[tokio::test]
async fn live_get_reviews_html_shows_checks_and_enforces_scope() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/", listener.local_addr().unwrap());
    let visits = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&visits);
    let fixture = Router::new()
        .route("/", get(move || {
            let observed = Arc::clone(&observed);
            async move {
                observed.fetch_add(1, Ordering::Relaxed);
                ([ (header::CONTENT_TYPE, "text/html"), (header::SET_COOKIE, "sid=test-secret; Path=/") ],
                    r#"<a href="/account?token=private">Account</a><form action="/login" method="post"><input type="password" name="password"></form>"#)
            }
        }))
        .route("/redirect", get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/")]) }))
        .route("/offscope", get(|| async { (StatusCode::FOUND, [(header::LOCATION, "http://127.0.0.1:1/")]) }));
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let app = app(None, None);
    for url in [
        target.as_str(),
        "file:///tmp/example",
        "https://example.test/?token=secret",
        "https://example.test/%6cogout",
    ] {
        let body = json!({"target": url, "authorized": url != target});
        assert_eq!(submit(&app, body).await.status(), StatusCode::BAD_REQUEST);
    }
    let blocked = start(&app, json!({"target": target, "authorized": true})).await;
    assert!(read_events(&app, &blocked, 0)
        .await
        .contains("destination is blocked"));
    assert_eq!(visits.load(Ordering::Relaxed), 0);

    let allowed = start(
        &app,
        json!({"target": format!("{target}redirect"), "authorized": true, "allow_internal": true,
        "source": {"kind": "source", "text": "const route = '/profile?token=hidden';"}}),
    )
    .await;
    let events = read_events(&app, &allowed, 0).await;
    assert!(events.contains("GET returned HTTP 302"));
    assert!(events.contains("GET returned HTTP 200"));
    assert!(events.contains("event: complete"));
    assert!(!read_events(&app, &allowed, 1).await.contains("id: 1\n"));
    assert_eq!(visits.load(Ordering::Relaxed), 1);

    let report = serde_json::from_str::<Value>(
        &text(get_response(&app, &format!("/api/scans/{allowed}/report.json")).await).await,
    )
    .unwrap();
    assert_eq!(
        report["endpoints"]["paths"],
        json!(["/account", "/login", "/profile"])
    );
    assert_eq!(report["endpoints"]["forms_total"], 1);
    assert_eq!(report["requests_sent"], 2);
    assert!(report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == "forms.password_transport" && check["status"] == "finding"));
    for (format, mime) in [
        ("json", "application/json"),
        ("html", "text/html; charset=utf-8"),
        ("md", "text/markdown; charset=utf-8"),
        ("sarif", "application/sarif+json"),
    ] {
        let response = get_response(&app, &format!("/api/scans/{allowed}/report.{format}")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], mime);
        let body = text(response).await;
        assert!(body.contains("Content-Security-Policy"));
        assert!(body.contains("/profile"));
        assert!(!body.contains("test-secret"));
        assert!(!body.contains("token=hidden"));
        assert!(!body.contains("token=private"));
    }

    let offscope = start(
        &app,
        json!({"target": format!("{target}offscope"), "authorized": true, "allow_internal": true}),
    )
    .await;
    let events = read_events(&app, &offscope, 0).await;
    assert!(events.contains("Stopped at a redirect"));
    assert_eq!(visits.load(Ordering::Relaxed), 1);
    server.abort();
}

#[tokio::test]
async fn password_protects_ui_and_report_api() {
    let app = app(None, Some("local-test-password"));
    let response = get_response(&app, "/api/scans").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
    let credentials = STANDARD.encode("operator:local-test-password");
    let response = send(
        &app,
        Request::get("/")
            .header(header::AUTHORIZATION, format!("Basic {credentials}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(text(response).await.contains("Start scan"));
}

#[tokio::test]
async fn stop_persists_partial_report_and_request_log() {
    let directory = std::env::temp_dir().join(format!("scan-test-{}", Uuid::new_v4()));
    let store = Store::open(directory.clone()).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/", listener.local_addr().unwrap());
    let received = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::clone(&received);
    let fixture = Router::new().route(
        "/",
        get(move || {
            let seen = Arc::clone(&seen);
            async move {
                seen.notify_one();
                tokio::time::sleep(Duration::from_secs(20)).await;
                "slow response"
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let app = app(Some(store.clone()), None);
    let id = start(
        &app,
        json!({"target": target, "authorized": true, "allow_internal": true}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(3), received.notified())
        .await
        .unwrap();
    let response = send(
        &app,
        Request::post(format!("/api/scans/{id}/stop"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(read_events(&app, &id, 0).await.contains("Audit stopped"));
    let saved = store.recent(64).await.unwrap();
    assert_eq!(saved.len(), 1);
    assert!(saved[0].1.report.stopped);
    assert_eq!(saved[0].1.report.requests_sent, 1);
    let audit = std::fs::read_to_string(directory.join(format!("{id}.jsonl"))).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(audit.trim()).unwrap()["method"],
        "GET"
    );
    server.abort();
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn har_review_uses_captured_responses_and_does_not_contact_the_origin() {
    let app = app(None, None);
    let entry = |url: &str, body: &str| {
        json!({
            "request": {"url": url, "method": "GET", "headers": [{"name": "Authorization", "value": "capture-secret"}]},
            "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "sid=private-cookie"}],
                "content": {"mimeType": "text/html", "text": body}}
        })
    };
    let capture = json!({"log": {"entries": [
        entry("http://127.0.0.1:1/account?key=private-query", "<a href='/settings'>Settings</a>"),
        entry("http://127.0.0.1:1/help", "<a href='/docs'>Docs</a>"),
        entry("https://offscope.test/", "<a href='/offscope'>Outside</a>")
    ]}});
    let id = start(
        &app,
        json!({"target": "http://127.0.0.1:1", "authorized": true, "capture": capture.to_string()}),
    )
    .await;
    let events = read_events(&app, &id, 0).await;
    assert!(events.contains("Reviewed 2 captured responses"));
    let raw = text(get_response(&app, &format!("/api/scans/{id}/report.json")).await).await;
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["requests_sent"], 0);
    assert_eq!(
        report["endpoints"]["paths"],
        json!(["/account", "/docs", "/help", "/settings"])
    );
    assert_eq!(report["captured"].as_array().unwrap().len(), 2);
    assert_eq!(report["captured"][0]["url"], "http://127.0.0.1:1/account");
    assert!(!raw.contains("capture-secret"));
    assert!(!raw.contains("private-cookie"));
    assert!(!raw.contains("private-query"));
    assert!(!raw.contains("offscope.test"));
}

#[tokio::test]
async fn live_api_review_reports_json_evidence_and_supplied_dom_source() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/token", listener.local_addr().unwrap());
    let fixture = Router::new().route("/token", get(|| async {
        (
            [(header::CONTENT_TYPE, "application/problem+json")],
            r#"{"access_token":"fixture-token","error":{"message":"SQLSTATE[00000]: fixture-detail"}}"#,
        )
    }));
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let app = app(None, None);
    let id = start(
        &app,
        json!({
            "target": target, "authorized": true, "allow_internal": true,
            "source": {"kind":"source", "text":"output.innerHTML = window.location.hash;"}
        }),
    )
    .await;
    assert!(read_events(&app, &id, 0)
        .await
        .contains("JSON API response inspected"));
    let report = text(get_response(&app, &format!("/api/scans/{id}/report.json")).await).await;
    for id in ["api.token_cache", "api.database_error", "source.dom_flow"] {
        assert!(report.contains(id));
    }
    assert!(!report.contains("fixture-token"));
    assert!(!report.contains("fixture-detail"));
    assert!(!report.contains("window.location.hash"));
    server.abort();
}

#[tokio::test]
async fn har_keeps_distinct_json_evidence_for_the_same_path() {
    let app = app(None, None);
    let entry = |control: &str| {
        json!({
            "request":{"method":"GET","url":"http://127.0.0.1:1/token"},
            "response":{"status":200,
              "headers":[{"name":"Cache-Control","value":control}],
              "content":{"mimeType":"application/json","text":"{\"access_token\":\"fixture-token\"}"}}
        })
    };
    let capture = json!({"log":{"entries":[entry("no-store"),entry("public"),entry("public")]}});
    let id = start(
        &app,
        json!({
            "target":"http://127.0.0.1:1","authorized":true,"capture":capture.to_string(),
        }),
    )
    .await;
    let _ = read_events(&app, &id, 0).await;
    let raw = text(get_response(&app, &format!("/api/scans/{id}/report.json")).await).await;
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["requests_sent"], 0);
    assert_eq!(report["captured"].as_array().unwrap().len(), 2);
    assert_eq!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["check_id"] == "api.token_cache")
            .count(),
        1
    );
    assert!(!raw.contains("fixture-token"));
}

#[tokio::test]
async fn openapi_review_exports_operations_without_contacting_the_target() {
    let app = app(None, None);
    let spec = json!({
        "openapi":"3.1.0", "security":[{"token":[]}],
        "components":{"securitySchemes":{"token":{"type":"apiKey","in":"query","name":"auth"}}},
        "paths":{"/account":{"get":{}},"/health":{"get":{"security":[]}}}
    });
    let id = start(
        &app,
        json!({
            "target":"http://127.0.0.1:1","authorized":true,"openapi":spec.to_string(),
        }),
    )
    .await;
    assert!(read_events(&app, &id, 0)
        .await
        .contains("Reviewed 2 declared API operations"));
    for format in ["json", "html", "md", "sarif"] {
        let response = get_response(&app, &format!("/api/scans/{id}/report.{format}")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let rendered = text(response).await;
        assert!(rendered.contains("/account"));
        assert!(rendered.contains("Authentication declared"));
        assert!(rendered.contains("Explicitly public"));
        if format == "json" {
            assert_eq!(
                serde_json::from_str::<Value>(&rendered).unwrap()["requests_sent"],
                0
            );
        }
    }
}

#[tokio::test]
async fn explicit_port_preserves_rate_limit_and_challenge_observations() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = Router::new().route("/", get(|| async {
        (
            StatusCode::TOO_MANY_REQUESTS,
            [("content-type", "text/html"), ("server", "nginx/fixture-version"),
             ("cf-mitigated", "challenge"), ("ratelimit-policy", "fixture-quota")],
            r#"<meta name="generator" content="WordPress fixture-version"><script src="/_next/static/main.js"></script>"#,
        )
    }));
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let app = app(None, None);
    let id = start(&app, json!({
        "target": "http://127.0.0.1:1/", "target_port":port, "authorized":true,"allow_internal":true,
    })).await;
    assert!(read_events(&app, &id, 0).await.contains("HTTP 429"));
    let raw = text(get_response(&app, &format!("/api/scans/{id}/report.json")).await).await;
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["target"], format!("http://127.0.0.1:{port}/"));
    assert_eq!(report["requests_sent"], 1);
    for id in [
        "controls.rate_limit",
        "controls.edge",
        "tech.nginx",
        "tech.next.js",
        "tech.wordpress",
    ] {
        assert!(report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["id"] == id && check["status"] == "observed"));
    }
    assert!(!raw.contains("fixture-version"));
    assert!(!raw.contains("fixture-quota"));
    server.abort();
}

#[tokio::test]
async fn reports_real_request_timings_and_limits_200_challenge_evidence() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = Router::new()
        .route(
            "/",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                (
                    [(header::CONTENT_TYPE, "text/html")],
                    r#"<a href="/reports/next">Next route</a>"#,
                )
            }),
        )
        .route(
            "/challenge",
            get(|| async {
                (
                    [("content-type", "text/html"), ("cf-mitigated", "challenge")],
                    "<p>Challenge fixture</p>",
                )
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let app = app(None, None);
    let base = format!("http://127.0.0.1:{port}");
    let scan = start(
        &app,
        json!({"target":base,"authorized":true,"allow_internal":true}),
    )
    .await;
    assert!(read_events(&app, &scan, 0)
        .await
        .contains("Evidence inspected"));
    let raw = text(get_response(&app, &format!("/api/scans/{scan}/report.json")).await).await;
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["validation"]["status"], "inspected");
    assert_eq!(report["validation"]["responses"], 1);
    assert_eq!(report["validation"]["parsed_bodies"], 1);
    assert!(report["requests"][0]["elapsed_us"].as_u64().unwrap() >= 25_000);
    assert!(
        report["timings"]["fetch_us"].as_u64().unwrap()
            <= report["timings"]["total_us"].as_u64().unwrap()
    );
    assert_eq!(report["endpoints"]["paths"], json!(["/reports/next"]));

    let challenge = start(
        &app,
        json!({
            "target":format!("{base}/challenge"),"authorized":true,"allow_internal":true
        }),
    )
    .await;
    assert!(read_events(&app, &challenge, 0)
        .await
        .contains("Limited evidence"));
    let raw = text(get_response(&app, &format!("/api/scans/{challenge}/report.json")).await).await;
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["status"], 200);
    assert_eq!(report["validation"]["status"], "limited");
    assert!(raw.contains("explicit edge challenge"));

    let reports: Value =
        serde_json::from_str(&text(get_response(&app, "/api/scans").await).await).unwrap();
    assert_eq!(reports[0]["validation_status"], "limited");
    assert!(reports[0]["finished_at"].is_string());
    assert_eq!(reports[0]["method"], "GET");
    server.abort();
}

#[tokio::test]
async fn captured_formats_and_tokens_are_reported_without_raw_values() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let app = app(None, None);
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
    let claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"fixture-sensitive-subject","exp":12345}"#);
    let token = format!("{header}.{claims}.fixtureSignature");
    let token_body = STANDARD.encode(json!({"id_token": token}).to_string());
    let archive = json!({"log":{"entries":[
      {"time":23.75,"request":{"method":"POST","url":"https://example.test/graphql",
        "headers":[{"name":"Authorization","value": format!("Bearer {token}")}],
        "postData":{"mimeType":"application/graphql","text":"private-fixture-request"}},
        "response":{"status":200,"content":{"mimeType":"application/graphql-response+json",
            "encoding":"base64","text":token_body}}},
      {"request":{"method":"POST","url":"https://example.test/rpc"},
        "response":{"status":200,"content":{"mimeType":"application/grpc+json","text":"{\"access_token\":\"fixture-framed-value\"}"}}},
      {"request":{"method":"POST","url":"https://example.test/soap"},
        "response":{"status":200,"content":{"mimeType":"application/soap+xml","text":"<Envelope/>"}}}
    ]}});
    let id = start(
        &app,
        json!({"target":"https://example.test","authorized":true,"capture":archive.to_string()}),
    )
    .await;
    let _ = read_events(&app, &id, 0).await;
    let body = text(get_response(&app, &format!("/api/scans/{id}/report.json")).await).await;
    let report: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(report["requests_sent"], 0);
    assert_eq!(report["captured"][0]["recorded_ms"], 23.75);
    assert_eq!(report["captured"][0]["parsed_body"], true);
    assert_eq!(report["captured"][1]["parsed_body"], false);
    assert_eq!(report["captured"][2]["parsed_body"], false);
    for evidence in [
        "GraphQL over HTTP",
        "Compact JWT-shaped",
        "gRPC",
        "SOAP XML",
        "Captured request uses Bearer",
    ] {
        assert!(body.contains(evidence));
    }
    for secret in [
        token.as_str(),
        &claims,
        &token_body,
        "fixture-sensitive-subject",
        "private-fixture-request",
        "fixture-framed-value",
    ] {
        assert!(!body.contains(secret));
    }
}
