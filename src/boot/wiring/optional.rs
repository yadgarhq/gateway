//! The one rule for whether an OPTIONAL hop (`wiki`, `queue`) is configured
//! (ADR-1851 step 1, ADR-1804, yaadgaar #1283). Both hops call
//! [`configured`], so the rule cannot drift between them.
//!
//! **KUBERNETES SERVICE LINKS.** A pod with `enableServiceLinks` true (the
//! default) gets `<SVC>_PORT=tcp://<ip>:<port>` for every Service in its
//! namespace, and no `<SVC>_HOST`. A Service named `queue` or `wiki`
//! therefore puts a `QUEUE_PORT` or `WIKI_PORT` into every new gateway pod
//! that no operator wrote. A `<HOP>_PORT` in that service-link form
//! (`tcp://`, `udp://` or `sctp://`, the protocol in lower case) while
//! `<HOP>_HOST` is unset is that injected value, and is not operator
//! configuration: the hop stays off, exactly as with both unset.
//!
//! Only the service-link form is set aside. A real half configuration still
//! refuses the boot: `<HOP>_HOST` with no port, or any other `<HOP>_PORT`
//! value (a number, empty, a typo) with no host. When `<HOP>_HOST` is
//! set the chart also renders `<HOP>_PORT` as a number, which overrides the
//! injected value; a service-link value beside a host is not a port number
//! and the dial refuses it.

use super::super::env_required;
use super::Boxed;

/// What the operator set for one hop, after a service-link port is set aside.
#[derive(Debug, PartialEq, Eq)]
enum Presence {
    /// Neither variable is operator configuration: the hop is off.
    Off,
    /// At least one variable is operator configuration: both are required.
    Stated,
}

/// The value Kubernetes injects as `<SVC>_PORT`: `<protocol>://<ip>:<port>`,
/// with the Service port's protocol in lower case.
fn service_link(value: &str) -> bool {
    ["tcp://", "udp://", "sctp://"]
        .iter()
        .any(|scheme| value.starts_with(scheme))
}

/// The rule itself, on the two raw values.
fn presence(host: Option<&str>, port: Option<&str>) -> Presence {
    let port = port.filter(|p| host.is_some() || !service_link(p));
    if host.is_none() && port.is_none() {
        Presence::Off
    } else {
        Presence::Stated
    }
}

/// Whether the deployment configured hop `prefix` (`"WIKI"`, `"QUEUE"`).
/// `Ok(false)`: off. `Ok(true)`: both variables are set and non-empty. An
/// `Err` names the one missing.
pub(super) fn configured(prefix: &str) -> Result<bool, Boxed> {
    let (host_key, port_key) = (format!("{prefix}_HOST"), format!("{prefix}_PORT"));
    let read = |key: &str| std::env::var_os(key).map(|v| v.to_string_lossy().into_owned());
    let (host, port) = (read(&host_key), read(&port_key));
    if presence(host.as_deref(), port.as_deref()) == Presence::Off {
        return Ok(false);
    }
    env_required(&host_key)?;
    env_required(&port_key)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{presence, Presence};

    #[test]
    fn both_unset_is_off() {
        assert_eq!(presence(None, None), Presence::Off);
    }

    #[test]
    fn an_injected_service_link_port_alone_is_off() {
        assert_eq!(presence(None, Some("tcp://10.0.0.5:50052")), Presence::Off);
    }

    #[test]
    fn a_plain_port_alone_is_stated() {
        assert_eq!(presence(None, Some("50052")), Presence::Stated);
    }

    #[test]
    fn every_service_link_protocol_alone_is_off() {
        for port in [
            "tcp://10.0.0.5:50052",
            "udp://10.0.0.5:50052",
            "sctp://10.0.0.5:50052",
        ] {
            assert_eq!(presence(None, Some(port)), Presence::Off, "{port:?}");
        }
    }

    #[test]
    fn a_port_alone_that_is_not_a_service_link_is_stated() {
        for port in [
            "",
            "5005x",
            "queue:50052",
            "http://queue:50052",
            "TCP://10.0.0.5:1",
        ] {
            assert_eq!(presence(None, Some(port)), Presence::Stated, "{port:?}");
        }
    }

    #[test]
    fn a_host_alone_is_stated() {
        assert_eq!(presence(Some("queue"), None), Presence::Stated);
    }

    #[test]
    fn a_host_keeps_any_port_value() {
        assert_eq!(presence(Some("queue"), Some("50052")), Presence::Stated);
        assert_eq!(
            presence(Some("queue"), Some("tcp://10.0.0.5:50052")),
            Presence::Stated
        );
    }
}
