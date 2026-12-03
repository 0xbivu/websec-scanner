use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use percent_encoding::percent_decode_str;
use reqwest::{header, redirect, Client, Response};
use tokio::{
    net::lookup_host,
    sync::Mutex,
    time::{sleep_until, timeout, Instant},
};
use url::{Host, Url};

use crate::{Level, Phase, Scan, Store};

pub const BODY_LIMIT: usize = 1024 * 1024;
const MAX_REQUESTS: usize = 4;

pub fn parse_target(input: &str, port: Option<u16>) -> Result<Url, &'static str> {
    let input = input.trim();
    let mut target = Url::parse(input)
        .ok()
        .filter(|url| {
            input.len() <= 2048
                && matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
        })
        .ok_or("Enter an HTTP or HTTPS URL without a query string or embedded credentials.")?;
    if let Some(port) = port {
        target
            .set_port(Some(port))
            .map_err(|_| "The target URL does not accept a port.")?;
    }
    if target.port() == Some(0) {
        return Err("Enter a target port between 1 and 65535.");
    }
    target.set_fragment(None);
    if target.path_segments().into_iter().flatten().any(|segment| {
        let decoded = percent_decode_str(segment).decode_utf8_lossy();
        if matches!(
            decoded.to_ascii_lowercase().as_str(),
            "change-password"
                | "change_password"
                | "reset-password"
                | "password-reset"
                | "sign-out"
        ) {
            return true;
        }
        decoded
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|part| {
                matches!(
                    part.to_ascii_lowercase().as_str(),
                    "logout"
                        | "signout"
                        | "delete"
                        | "remove"
                        | "checkout"
                        | "unsubscribe"
                        | "destroy"
                        | "resetpassword"
                )
            })
    }) {
        return Err("This path appears to perform a state-changing action. Enter the application's page URL instead.");
    }
    Ok(target)
}

pub async fn fetch(
    mut target: Url,
    allow_internal: bool,
    pace: &Mutex<Instant>,
    scan: &Scan,
    store: Option<&Store>,
) -> Result<(Url, Response), &'static str> {
    for hop in 1..=MAX_REQUESTS {
        let mut client = Client::builder()
            .redirect(redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .user_agent(crate::APP_NAME)
            .timeout(Duration::from_secs(10));
        let (host, addresses) = check_addresses(&target, allow_internal).await?;
        if let Host::Domain(host) = host {
            // Pin validated addresses while retaining the HTTP hostname and TLS verification.
            client = client.resolve_to_addrs(host, &addresses);
        }
        let client = client
            .build()
            .map_err(|_| "The HTTPS client could not be initialized.")?;
        {
            let mut next = pace.lock().await;
            sleep_until(*next).await;
            *next = Instant::now() + Duration::from_millis(200);
        }
        scan.record_request(&target, store).await?;
        let requested_at = Instant::now();
        let response = client.get(target.clone()).send().await;
        scan.record_response(
            response
                .as_ref()
                .ok()
                .map(|response| response.status().as_u16()),
            requested_at.elapsed().as_micros() as u64,
        );
        let response = response.map_err(|error| {
            if error.is_timeout() {
                "The response timed out."
            } else if error.is_connect() {
                "Could not connect to the selected host and port. Check the address, port, protocol, and TLS certificate."
            } else {
                "Could not get an HTTP response from the selected endpoint."
            }
        })?;
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Ok((target, response));
        }
        let next = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|location| target.join(location).ok())
            .and_then(|url| parse_target(url.as_str(), None).ok());
        if let Some(next) = next
            .filter(|next| hop < MAX_REQUESTS && redirect_allowed(&target, next) && *next != target)
        {
            scan.log(
                Phase::Response,
                Level::Info,
                "Following an in-scope redirect".into(),
            );
            target = next;
        } else {
            scan.log(
                Phase::Response,
                Level::Warn,
                "Stopped at a redirect outside the allowed scope or redirect limit".into(),
            );
            return Ok((target, response));
        }
    }
    Err("Redirect limit reached.")
}

fn redirect_allowed(from: &Url, to: &Url) -> bool {
    from.origin() == to.origin()
        || (from.scheme() == "http"
            && to.scheme() == "https"
            && from.host() == to.host()
            && from.port_or_known_default() == Some(80)
            && to.port_or_known_default() == Some(443))
}

async fn check_addresses(
    target: &Url,
    allow_internal: bool,
) -> Result<(Host<&str>, Vec<SocketAddr>), &'static str> {
    let port = target
        .port_or_known_default()
        .ok_or("The URL has no usable port.")?;
    let host = target.host().ok_or("The URL has no host.")?;
    let addresses: Vec<SocketAddr> = match host {
        Host::Ipv4(ip) => vec![SocketAddr::new(ip.into(), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(ip.into(), port)],
        Host::Domain(host) => timeout(Duration::from_secs(3), lookup_host((host, port)))
            .await
            .map_err(|_| "DNS resolution timed out.")?
            .map_err(|_| "The hostname could not be resolved.")?
            .collect(),
    };
    if addresses.is_empty() {
        return Err("The hostname has no usable addresses.");
    }
    if addresses
        .iter()
        .any(|address| !address_allowed(address.ip(), allow_internal))
    {
        return Err("The destination is blocked. Private and loopback addresses require the private-target option. Link-local and reserved destinations are blocked.");
    }
    Ok((host, addresses))
}

fn address_allowed(ip: IpAddr, allow_internal: bool) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            if ip.is_private() || ip.is_loopback() {
                return allow_internal;
            }
            !matches!(
                ip.octets(),
                [0 | 127 | 224..=255, ..]
                    | [100, 64..=127, ..]
                    | [169, 254, ..]
                    | [192, 0, 0 | 2, _]
                    | [192, 88, 99, _]
                    | [198, 18 | 19, ..]
                    | [198, 51, 100, _]
                    | [203, 0, 113, _]
            )
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                return address_allowed(ip.into(), allow_internal);
            }
            if ip.is_loopback() || ip.is_unique_local() {
                return allow_internal;
            }
            let [first, second, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002 | 0x3fff, _)
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_special_use_and_requires_opt_in_for_local_addresses() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            let ip = ip.parse().unwrap();
            assert!(!address_allowed(ip, false));
            assert!(address_allowed(ip, true));
        }
        for ip in [
            "169.254.169.254",
            "fe80::1",
            "100.64.0.1",
            "0.0.0.0",
            "ff02::1",
        ] {
            assert!(!address_allowed(ip.parse().unwrap(), true));
        }
        for ip in ["8.8.8.8", "2606:4700::1111"] {
            assert!(address_allowed(ip.parse().unwrap(), false));
        }
    }
}
