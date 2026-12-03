use std::{collections::BTreeSet, sync::LazyLock};

use regex::Regex;
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

pub const SOURCE_LIMIT: usize = 256 * 1024;
const ENDPOINT_LIMIT: usize = 500;
const FORM_LIMIT: usize = 200;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Source,
    Paths,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSource {
    pub kind: SourceKind,
    pub text: String,
}

#[derive(Default, Deserialize, Serialize)]
pub struct EndpointInventory {
    pub paths: Vec<String>,
    pub truncated: bool,
    #[serde(default)]
    pub forms: Vec<Form>,
    #[serde(default)]
    pub forms_total: usize,
}

#[derive(Deserialize, Serialize)]
pub struct Form {
    pub method: String,
    pub action: Option<String>,
    pub fields: Vec<String>,
    pub password: bool,
    pub uploads_files: bool,
    pub token_hint: bool,
}

#[derive(Default)]
pub struct PageEvidence {
    pub mixed_resources: usize,
    pub external_assets: usize,
    pub missing_integrity: usize,
    pub insecure_password_forms: usize,
    pub url_password_forms: usize,
    pub post_without_token_hint: usize,
    pub technology_hints: BTreeSet<(&'static str, &'static str)>,
}

// shortcut: quoted inline paths may contain false positives, use a JavaScript parser for computed references.
static INLINE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"](?P<path>/(?:[^'"\s<>]+))['"]"#).expect("inline path pattern")
});
static LINKS: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse("a[href], area[href], link[href], script[src], iframe[src], img[src], video[src], audio[src], source[src]").expect("link selector")
});
static SCRIPTS: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("script:not([src])").expect("script selector"));
static BASE: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("base[href]").expect("base selector"));
static FORMS: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("form").expect("form selector"));
static FIELDS: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("input, textarea, select").expect("field selector"));
static META: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("meta[name][content]").expect("metadata selector"));

pub fn inspect(
    target: &Url,
    html: Option<&str>,
    source: Option<EndpointSource>,
) -> (EndpointInventory, Option<PageEvidence>) {
    let mut inventory = EndpointInventory::default();
    let mut paths = BTreeSet::new();
    let mut add_path = |url: &Url| {
        if url.origin() == target.origin()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path().len() <= 512
        {
            if paths.len() < ENDPOINT_LIMIT {
                paths.insert(url.path().to_owned());
            } else if !paths.contains(url.path()) {
                inventory.truncated = true;
            }
        }
    };

    let evidence = html.map(|html| {
        let document = Html::parse_document(html);
        let base = document
            .select(&BASE)
            .next()
            .and_then(|base| base.value().attr("href"))
            .and_then(|href| target.join(href).ok())
            .filter(|url| matches!(url.scheme(), "http" | "https"))
            .unwrap_or_else(|| target.clone());
        let mut evidence = PageEvidence::default();
        for meta in document.select(&META) {
            if !meta
                .value()
                .attr("name")
                .is_some_and(|name| name.eq_ignore_ascii_case("generator"))
            {
                continue;
            }
            let generator = meta.value().attr("content").unwrap_or_default();
            let family = generator
                .split_ascii_whitespace()
                .next()
                .unwrap_or_default();
            for name in ["WordPress", "Drupal", "Joomla!", "Hugo", "Astro"] {
                if family.eq_ignore_ascii_case(name) {
                    evidence
                        .technology_hints
                        .insert((name, "Declared by the HTML generator metadata"));
                }
            }
        }
        for element in document.select(&LINKS) {
            let attrs = element.value();
            let Some(reference) = attrs.attr("href").or_else(|| attrs.attr("src")) else {
                continue;
            };
            let Ok(url) = base.join(reference) else {
                continue;
            };
            add_path(&url);
            if url.origin() == target.origin() && matches!(attrs.name(), "script" | "img" | "link")
            {
                let path = url.path();
                for (prefix, name, hint) in [
                    (
                        "/_next/static/",
                        "Next.js",
                        "Same-origin asset under /_next/static/",
                    ),
                    ("/_nuxt/", "Nuxt", "Same-origin asset under /_nuxt/"),
                    ("/_astro/", "Astro", "Same-origin asset under /_astro/"),
                    (
                        "/wp-content/",
                        "WordPress",
                        "Same-origin asset under /wp-content/",
                    ),
                    (
                        "/wp-includes/",
                        "WordPress",
                        "Same-origin asset under /wp-includes/",
                    ),
                ] {
                    if path.starts_with(prefix) {
                        evidence.technology_hints.insert((name, hint));
                    }
                }
            }
            let stylesheet = attrs.name() == "link"
                && attrs.attr("rel").is_some_and(|rel| {
                    rel.split_ascii_whitespace()
                        .any(|token| token.eq_ignore_ascii_case("stylesheet"))
                });
            if target.scheme() == "https"
                && url.scheme() == "http"
                && (stylesheet
                    || matches!(
                        attrs.name(),
                        "script" | "iframe" | "img" | "video" | "audio" | "source"
                    ))
            {
                evidence.mixed_resources += 1;
            }
            if (stylesheet || attrs.name() == "script")
                && matches!(url.scheme(), "http" | "https")
                && url.origin() != target.origin()
            {
                evidence.external_assets += 1;
                if attrs
                    .attr("integrity")
                    .is_none_or(|value| value.trim().is_empty())
                {
                    evidence.missing_integrity += 1;
                }
            }
        }

        for form in document.select(&FORMS) {
            let action = match form
                .value()
                .attr("action")
                .filter(|value| !value.trim().is_empty())
            {
                Some(value) => base.join(value).ok(),
                None => Some(target.clone()),
            };
            let method = match form
                .value()
                .attr("method")
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("post") => "POST",
                Some("dialog") => continue,
                _ => "GET",
            };
            let mut fields = BTreeSet::new();
            let (mut password, mut uploads_files, mut token_hint) = (false, false, false);
            for field in form.select(&FIELDS) {
                let attrs = field.value();
                if attrs.attr("disabled").is_some() {
                    continue;
                }
                let field_type = attrs.attr("type").unwrap_or_default();
                password |= field_type.eq_ignore_ascii_case("password");
                uploads_files |= field_type.eq_ignore_ascii_case("file");
                if let Some(name) = attrs.attr("name").filter(|name| safe_field_name(name)) {
                    let lower = name.to_ascii_lowercase();
                    token_hint |= field_type.eq_ignore_ascii_case("hidden")
                        && (lower.contains("csrf")
                            || lower.contains("xsrf")
                            || lower == "_token"
                            || lower == "__requestverificationtoken");
                    if fields.len() < 40 {
                        fields.insert(name.to_owned());
                    }
                }
            }
            if let Some(url) = &action {
                add_path(url);
            }
            inventory.forms_total += 1;
            evidence.insecure_password_forms += usize::from(
                password
                    && (target.scheme() == "http"
                        || action.as_ref().is_some_and(|url| url.scheme() == "http")),
            );
            evidence.url_password_forms += usize::from(password && method == "GET");
            evidence.post_without_token_hint += usize::from(method == "POST" && !token_hint);
            if inventory.forms.len() < FORM_LIMIT {
                inventory.forms.push(Form {
                    method: method.to_owned(),
                    action: action
                        .filter(|url| url.origin() == target.origin() && url.path().len() <= 512)
                        .map(|url| url.path().to_owned()),
                    fields: fields.into_iter().collect(),
                    password,
                    uploads_files,
                    token_hint,
                });
            }
        }

        for script in document.select(&SCRIPTS) {
            for text in script.text() {
                for path in inline_paths(text) {
                    if let Ok(url) = base.join(path) {
                        add_path(&url);
                    }
                }
            }
        }
        evidence
    });

    if let Some(source) = source {
        let candidates: Box<dyn Iterator<Item = &str>> = match source.kind {
            SourceKind::Source => Box::new(inline_paths(&source.text)),
            SourceKind::Paths => Box::new(source.text.lines().map(str::trim).filter(|path| {
                path.starts_with('/') || path.starts_with("https://") || path.starts_with("http://")
            })),
        };
        for candidate in candidates {
            if let Ok(url) = target.join(candidate) {
                add_path(&url);
            }
        }
    }
    inventory.paths = paths.into_iter().collect();
    (inventory, evidence)
}

fn inline_paths(text: &str) -> impl Iterator<Item = &str> {
    INLINE_PATH
        .captures_iter(text)
        .filter_map(|capture| capture.get(1).map(|value| value.as_str()))
}

fn safe_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-[]".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_paths_and_forms_without_field_values_or_cross_origin_paths() {
        let base = Url::parse("https://example.test/section/index").unwrap();
        let html = r#"
            <a href="../account?q=private">Account</a>
            <form method=post action="/profile?token=hidden">
              <input type=hidden name=csrf value="private-value">
              <input name=password type=password>
            </form>
            <script src="http://other.test/script.js"></script>
            <script>const path = '/api/items?key=private';</script>
        "#;
        let (inventory, evidence) = inspect(&base, Some(html), None);
        assert_eq!(inventory.paths, ["/account", "/api/items", "/profile"]);
        let evidence = evidence.unwrap();
        assert_eq!(evidence.mixed_resources, 1);
        assert_eq!(evidence.missing_integrity, 1);
        assert_eq!(evidence.post_without_token_hint, 0);
        let form = &inventory.forms[0];
        assert_eq!(form.fields, ["csrf", "password"]);
        assert!(form.password);
        assert!(form.token_hint);
    }
}
