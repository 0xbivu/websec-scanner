pub(super) fn allows_unrestricted_inline<'a>(policies: impl Iterator<Item = &'a str>) -> bool {
    let policies: Vec<_> = policies.flat_map(|policy| policy.split(',')).collect();
    ["script-src-elem", "script-src-attr"]
        .into_iter()
        .any(|kind| {
            let mut explicit = false;
            for policy in &policies {
                let Some(sources) = effective_sources(policy, kind) else {
                    continue;
                };
                if !allows_inline(sources) {
                    return false;
                }
                explicit = true;
            }
            explicit
        })
}

fn effective_sources<'a>(policy: &'a str, kind: &str) -> Option<&'a str> {
    [kind, "script-src", "default-src"]
        .into_iter()
        .find_map(|name| {
            policy.split(';').find_map(|part| {
                let part = part.trim();
                let (directive, sources) =
                    part.split_once(char::is_whitespace).unwrap_or((part, ""));
                directive.eq_ignore_ascii_case(name).then_some(sources)
            })
        })
}

fn allows_inline(sources: &str) -> bool {
    let mut allows = false;
    for token in sources.split_ascii_whitespace() {
        let token = token.to_ascii_lowercase();
        if token == "'strict-dynamic'"
            || ["'nonce-", "'sha256-", "'sha384-", "'sha512-"]
                .into_iter()
                .any(|prefix| {
                    token
                        .strip_prefix(prefix)
                        .and_then(|value| value.strip_suffix('\''))
                        .is_some_and(|value| {
                            !value.is_empty()
                                && value.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric() || b"+/-_=".contains(&byte)
                                })
                        })
                })
        {
            return false;
        }
        allows |= token == "'unsafe-inline'";
    }
    allows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_inline_sources_across_directives_and_policies() {
        assert!(allows_unrestricted_inline(
            ["script-src 'self' 'unsafe-inline'"].into_iter()
        ));
        assert!(!allows_unrestricted_inline(
            ["script-src 'unsafe-inline' 'nonce-test'"].into_iter()
        ));
        assert!(!allows_unrestricted_inline(
            ["script-src 'unsafe-inline'", "default-src 'none'"].into_iter()
        ));
        assert!(!allows_unrestricted_inline(
            ["script-src 'unsafe-inline'; script-src-elem 'none'; script-src-attr 'none'"]
                .into_iter()
        ));
        assert!(allows_unrestricted_inline(
            ["script-src 'unsafe-inline'; script-src-elem 'none'"].into_iter()
        ));
        assert!(!allows_unrestricted_inline(
            ["object-src 'none'"].into_iter()
        ));
    }
}
