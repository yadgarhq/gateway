//! Tests for the trusted-range guards in [`super`] (yaadgaar 1207, ADR-1804).
//!
//! Three refusals, each at boot and each naming the entry, and one test that
//! pins the address-family guard in `Cidr::contains_exactly`. That guard
//! survived a mutation run: replacing it with `true` broke no test.

use super::*;

fn refused(entry: &str) -> TrustBoundaryError {
    TrustBoundary::parse("1", entry).expect_err(entry)
}

fn peer_is_observed_not_attributed(range: &str, peer: &str) {
    let boundary = TrustBoundary::parse("1", range).expect("the range parses");
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
    let peer: IpAddr = peer.parse().expect("the peer parses");
    let got = Source::resolve(&boundary, Some(peer), &headers);
    assert!(
        matches!(got, Source::Observed(p) if p == peer),
        "{range} must not admit {peer}: {got:?}"
    );
}

#[test]
fn a_v4_range_never_admits_a_v6_peer() {
    // Without the family guard, the v4 mask covers only the low 32 bits, so
    // this v6 peer would match 10.0.0.0/24 on its low bits alone.
    peer_is_observed_not_attributed("10.0.0.0/24", "2001:db8::a00:5");
}

#[test]
fn a_v6_range_never_admits_a_v4_peer() {
    // The mirror case: `::/120` has an all-zero network, so a v4 peer's bits
    // match it without the guard.
    peer_is_observed_not_attributed("::/120", "0.0.0.5");
}

#[test]
fn a_range_of_the_same_family_still_admits_its_peer() {
    let boundary = TrustBoundary::parse("1", "10.0.0.0/24,2001:db8::/32").expect("parses");
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
    for peer in ["10.0.0.9", "2001:db8::1"] {
        let got = Source::resolve(&boundary, Some(peer.parse().unwrap()), &headers);
        assert!(matches!(got, Source::Attributed(_)), "{peer}: {got:?}");
    }
}

#[test]
fn a_zero_prefix_is_refused_naming_the_entry() {
    for entry in ["0.0.0.0/0", "::/0"] {
        let err = refused(entry);
        assert!(
            matches!(&err, TrustBoundaryError::ZeroPrefix(e) if e == entry),
            "{entry}: {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains(entry) && text.contains("ADR-0520"), "{text}");
    }
}

#[test]
fn a_v4_mapped_range_is_refused_naming_the_entry() {
    for entry in ["::ffff:10.0.0.0/120", "::ffff:a00:0/120", "::FFFF:0:0/96"] {
        let err = refused(entry);
        assert!(
            matches!(&err, TrustBoundaryError::V4Mapped(e) if e == entry),
            "{entry}: {err:?}"
        );
        assert!(err.to_string().contains(entry), "{err}");
    }
}

#[test]
fn a_prefix_with_leading_zeros_is_refused_naming_the_entry() {
    for entry in [
        "10.0.0.0/0008",
        "10.0.0.0/08",
        "2001:db8::/032",
        "10.0.0.0/00",
    ] {
        let err = refused(entry);
        assert!(
            matches!(&err, TrustBoundaryError::LeadingZeros(e) if e == entry),
            "{entry}: {err:?}"
        );
        assert!(err.to_string().contains(entry), "{err}");
    }
}

#[test]
fn the_boundary_values_of_the_guards_still_parse() {
    // /1 and /32 are the nearest legal prefixes to /0 and /33; a plain /8 has
    // no leading zero; a v6 range just outside ::ffff:0:0/96 is not mapped.
    for entry in [
        "0.0.0.0/1",
        "10.0.0.1/32",
        "10.0.0.0/8",
        "::/1",
        "::fffe:0:0/96",
    ] {
        TrustBoundary::parse("1", entry).unwrap_or_else(|e| panic!("{entry}: {e:?}"));
    }
}
