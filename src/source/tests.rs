//! Tests for [`super`].
//!
//! **The assertion that matters is that a FORGED entry is not believed**, not
//! that some address came out. "An address was recorded" passes identically
//! against the naive implementation that takes the leftmost `X-Forwarded-For`
//! entry — the check-that-cannot-fail shape this project keeps finding. So every
//! test below that supplies a chain supplies a forged leftmost entry and names
//! the value that must NOT be chosen.
//!
//! The addresses are RFC 5737 documentation ranges, chosen so that no value here
//! could have come from the implementation: `192.0.2.0/24`, `198.51.100.0/24` and
//! `203.0.113.0/24` appear nowhere in `source.rs`.

use super::*;

/// The socket's own remote address in every test that has one. Distinct from
/// every documentation range below, so "the peer leaked into the answer" is
/// visible rather than coincidental.
const PEER: &str = "10.244.3.11";

fn peer() -> Option<IpAddr> {
    Some(PEER.parse().expect("the peer address parses"))
}

/// The range every declared boundary in the counting tests trusts. It holds
/// [`PEER`], so those tests exercise the chain rather than the peer check; the
/// peer check has its own section below.
const PROXIES: &str = "10.244.0.0/16";

/// A declared boundary of `n` hops whose trusted range holds [`PEER`]. Zero
/// hops takes no list, because the gateway is then exposed directly.
fn hops(n: u32) -> TrustBoundary {
    let proxies = if n == 0 { "" } else { PROXIES };
    TrustBoundary::parse(&n.to_string(), proxies).expect("the boundary parses")
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("the address parses")
}

/// One `X-Forwarded-For` header line.
fn xff(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(X_FORWARDED_FOR, value.parse().expect("a valid header"));
    headers
}

// ---- The refusing default ------------------------------------------------

#[test]
fn undeclared_records_no_address_even_though_a_header_arrived() {
    let source = Source::resolve(
        &TrustBoundary::Undeclared,
        peer(),
        &xff("203.0.113.7, 198.51.100.4"),
    );
    // THE POINT OF THE TASK: unconfigured means unknown, so the audit record
    // carries nothing rather than the header's value.
    assert_eq!(source.attributed(), None);
    // And it is still keyable, on the hop this process actually saw.
    assert_eq!(source.key(), Some(ip(PEER)));
}

#[test]
fn undeclared_with_no_header_at_all_still_records_no_address() {
    let source = Source::resolve(&TrustBoundary::Undeclared, peer(), &HeaderMap::new());
    assert_eq!(source.attributed(), None);
}

#[test]
fn no_peer_and_no_boundary_is_unknown_and_keys_nothing() {
    let source = Source::resolve(&TrustBoundary::Undeclared, None, &xff("203.0.113.7"));
    assert_eq!(source, Source::Unknown);
    assert_eq!(source.attributed(), None);
    assert_eq!(source.key(), None);
}

// ---- Counting from the right ---------------------------------------------

#[test]
fn one_hop_takes_the_rightmost_entry_and_not_the_forged_leftmost_one() {
    // Three entries. The caller wrote the first two; the single trusted proxy
    // appended the third.
    let source = Source::resolve(
        &hops(1),
        peer(),
        &xff("192.0.2.9, 198.51.100.4, 203.0.113.7"),
    );
    assert_eq!(source.attributed(), Some(ip("203.0.113.7")));
    // NAMED EXPLICITLY, because this is the value the naive implementation
    // returns and the one an attacker chooses.
    assert_ne!(source.attributed(), Some(ip("192.0.2.9")));
}

#[test]
fn two_hops_takes_the_second_entry_from_the_right() {
    let source = Source::resolve(
        &hops(2),
        peer(),
        &xff("192.0.2.9, 198.51.100.4, 203.0.113.7"),
    );
    // The off-by-one that matters: not the rightmost, not the leftmost, not the
    // second from the LEFT (which is the same entry only for a 3-list, so the
    // four-entry case below separates them).
    assert_eq!(source.attributed(), Some(ip("198.51.100.4")));
}

#[test]
fn two_hops_counts_from_the_right_rather_than_the_left() {
    // FOUR entries, so "second from the right" and "second from the left" are
    // different values. A three-entry list cannot tell those two implementations
    // apart, which is why this case exists separately.
    let source = Source::resolve(
        &hops(2),
        peer(),
        &xff("192.0.2.9, 192.0.2.44, 198.51.100.4, 203.0.113.7"),
    );
    assert_eq!(source.attributed(), Some(ip("198.51.100.4")));
    assert_ne!(source.attributed(), Some(ip("192.0.2.44")));
}

#[test]
fn zero_hops_attributes_the_peer_and_ignores_the_header() {
    // A DECLARED zero is not the same fact as no declaration: this deployment
    // says it is exposed directly, so the socket's remote address IS the client's
    // and is honestly attributable.
    let source = Source::resolve(&hops(0), peer(), &xff("203.0.113.7"));
    assert_eq!(source.attributed(), Some(ip(PEER)));
    assert_ne!(source.attributed(), Some(ip("203.0.113.7")));
}

#[test]
fn entries_spread_across_several_header_lines_are_one_chain_in_order() {
    // `HeaderMap::get` returns only the first line. Reading one line here would
    // see a chain of length two, take index `2 - 1 = 1`, and attribute the
    // request to 198.51.100.4 — a caller-written entry.
    let mut headers = HeaderMap::new();
    headers.append(X_FORWARDED_FOR, "192.0.2.9, 198.51.100.4".parse().unwrap());
    headers.append(X_FORWARDED_FOR, "203.0.113.7".parse().unwrap());
    let source = Source::resolve(&hops(1), peer(), &headers);
    assert_eq!(source.attributed(), Some(ip("203.0.113.7")));
    assert_ne!(source.attributed(), Some(ip("198.51.100.4")));
}

// ---- Every failure to attribute refuses, and still keys ------------------

#[test]
fn a_chain_shorter_than_the_declared_depth_is_not_attributable() {
    let source = Source::resolve(&hops(3), peer(), &xff("203.0.113.7"));
    assert_eq!(source.attributed(), None);
    // BUT STILL THROTTLEABLE. Stripping entries must not buy an unthrottled
    // login — that would be a bypass rather than caution.
    assert_eq!(source.key(), Some(ip(PEER)));
}

#[test]
fn a_missing_header_under_a_declared_boundary_is_not_attributable() {
    let source = Source::resolve(&hops(1), peer(), &HeaderMap::new());
    assert_eq!(source.attributed(), None);
    assert_eq!(source.key(), Some(ip(PEER)));
}

#[test]
fn an_entry_that_is_not_an_address_is_not_attributable() {
    let source = Source::resolve(&hops(1), peer(), &xff("203.0.113.7, unknown"));
    assert_eq!(source.attributed(), None);
    assert_eq!(source.key(), Some(ip(PEER)));
}

#[test]
fn an_undecodable_header_line_discards_the_whole_chain() {
    // One line this process cannot decode. Skipping it would shorten the chain by
    // the caller's choice, which moves the index counted from the right.
    let mut headers = HeaderMap::new();
    headers.append(
        X_FORWARDED_FOR,
        axum::http::HeaderValue::from_bytes(b"\xff\xfe").expect("a valid header value"),
    );
    headers.append(X_FORWARDED_FOR, "203.0.113.7".parse().unwrap());
    let source = Source::resolve(&hops(1), peer(), &headers);
    assert_eq!(source.attributed(), None);
    assert_eq!(source.key(), Some(ip(PEER)));
}

#[test]
fn an_empty_header_is_not_a_chain() {
    let source = Source::resolve(&hops(1), peer(), &xff(""));
    assert_eq!(source.attributed(), None);
}

#[test]
fn a_bracketed_ipv6_entry_is_read() {
    let source = Source::resolve(&hops(1), peer(), &xff("[2001:db8::7]"));
    assert_eq!(source.attributed(), Some(ip("2001:db8::7")));
}

// ---- Reading the declaration ---------------------------------------------

#[test]
fn an_unset_boundary_is_undeclared_rather_than_zero() {
    // THE DISTINCTION THE WHOLE MODULE RESTS ON. If an empty string parsed as
    // `Hops(0)` every unconfigured deployment behind an ingress would attribute
    // every request to the proxy, which is a wrong address rather than none.
    assert_eq!(
        TrustBoundary::parse("", "").expect("empty parses"),
        TrustBoundary::Undeclared
    );
    assert_eq!(
        TrustBoundary::parse("   ", "").expect("blank parses"),
        TrustBoundary::Undeclared
    );
    assert_eq!(
        TrustBoundary::parse("0", "").expect("zero parses"),
        TrustBoundary::Hops {
            hops: 0,
            proxies: Vec::new()
        }
    );
}

#[test]
fn a_declared_count_is_read() {
    assert_eq!(
        TrustBoundary::parse("1", PROXIES).expect("one parses"),
        hops(1)
    );
    assert_eq!(
        TrustBoundary::parse(" 2 ", PROXIES).expect("padded parses"),
        hops(2)
    );
}

#[test]
fn a_boundary_that_is_not_a_number_is_refused_rather_than_defaulted() {
    // REFUSED AT BOOT, not silently taken as `Undeclared`: a typo that turned
    // into the refusing default would look exactly like a deployment that had not
    // configured this, and the operator who set it would never learn.
    assert!(matches!(
        TrustBoundary::parse("one", ""),
        Err(TrustBoundaryError::NotANumber(_))
    ));
    assert!(matches!(
        TrustBoundary::parse("-1", ""),
        Err(TrustBoundaryError::NotANumber(_))
    ));
    // The STRING "null" too (yaadgaar 280): what a chart would hand over if it
    // ever quoted a YAML null. Refused like any other word, never `Undeclared`.
    assert!(matches!(
        TrustBoundary::parse("null", ""),
        Err(TrustBoundaryError::NotANumber(_))
    ));
}

#[test]
fn a_boundary_deeper_than_any_real_chain_is_refused() {
    assert!(matches!(
        TrustBoundary::parse("17", ""),
        Err(TrustBoundaryError::TooDeep(17))
    ));
    assert_eq!(
        TrustBoundary::parse("16", PROXIES).expect("the bound itself parses"),
        hops(16)
    );
}

// ---- The peer check (ADR-0520, audit AU1) --------------------------------
//
// The plan's fixed addresses: proxy peer `10.0.0.5`, client `198.51.100.7`,
// forged entry `203.0.113.9`, direct caller `192.0.2.44`.

/// AU1's values: one hop, and the proxy's range.
fn au1() -> TrustBoundary {
    TrustBoundary::parse("1", "10.0.0.0/24").expect("AU1's values parse")
}

#[test]
fn named_test_a_a_peer_in_the_range_attributes_the_rightmost_entry() {
    let source = Source::resolve(
        &au1(),
        Some(ip("10.0.0.5")),
        &xff("203.0.113.9, 198.51.100.7"),
    );
    assert_eq!(source, Source::Attributed(ip("198.51.100.7")));
    assert_eq!(source.attributed(), Some(ip("198.51.100.7")));
    assert_ne!(source.attributed(), Some(ip("203.0.113.9")));
}

#[test]
fn a_peer_outside_the_range_is_observed_and_never_attributed() {
    let source = Source::resolve(&au1(), Some(ip("192.0.2.44")), &xff("203.0.113.9"));
    assert_eq!(source, Source::Observed(ip("192.0.2.44")));
    assert_eq!(source.attributed(), None);
}

#[test]
fn a_peer_outside_the_range_still_keys_the_throttle_on_the_peer() {
    // `Observed`, NEVER `Unknown`: an `Unknown` arm would key nothing, and a
    // caller outside the range would get an unthrottled login (design doc §5).
    let source = Source::resolve(&au1(), Some(ip("192.0.2.44")), &xff("203.0.113.9"));
    assert_eq!(source.key(), Some(ip("192.0.2.44")));
    assert_ne!(source, Source::Unknown);
}

#[test]
fn named_test_b_both_keys_empty_attributes_nothing() {
    let boundary = TrustBoundary::parse("", "").expect("both empty parses");
    let source = Source::resolve(&boundary, Some(ip("10.0.0.5")), &xff("203.0.113.9"));
    assert_eq!(source, Source::Observed(ip("10.0.0.5")));
    assert_eq!(source.attributed(), None);
    assert_ne!(source.key(), Some(ip("203.0.113.9")));
}

#[test]
fn an_ipv4_mapped_peer_from_a_dual_stack_listener_matches_its_v4_range() {
    let source = Source::resolve(
        &au1(),
        Some(ip("::ffff:10.0.0.5")),
        &xff("203.0.113.9, 198.51.100.7"),
    );
    assert_eq!(source, Source::Attributed(ip("198.51.100.7")));
}

#[test]
fn an_ipv4_mapped_peer_outside_the_range_keeps_its_own_throttle_key() {
    // The peer is canonicalised for the CHECK only. The throttle key does not
    // move (AU1, D74).
    let source = Source::resolve(&au1(), Some(ip("::ffff:192.0.2.44")), &xff("203.0.113.9"));
    assert_eq!(source, Source::Observed(ip("::ffff:192.0.2.44")));
}

#[test]
fn zero_hops_and_an_empty_list_attributes_the_peer_without_reading_the_header() {
    let boundary = TrustBoundary::parse("0", "").expect("zero and empty parses");
    let source = Source::resolve(&boundary, Some(ip("192.0.2.44")), &xff("203.0.113.9"));
    assert_eq!(source, Source::Attributed(ip("192.0.2.44")));
}

#[test]
fn an_ipv6_range_holds_an_ipv6_peer_and_no_ipv4_peer() {
    let boundary = TrustBoundary::parse("1", "2001:db8:a::/48").expect("a v6 range parses");
    let inside = Source::resolve(
        &boundary,
        Some(ip("2001:db8:a::5")),
        &xff("203.0.113.9, 198.51.100.7"),
    );
    assert_eq!(inside, Source::Attributed(ip("198.51.100.7")));
    let outside = Source::resolve(&boundary, Some(ip("10.0.0.5")), &xff("198.51.100.7"));
    assert_eq!(outside, Source::Observed(ip("10.0.0.5")));
}

#[test]
fn any_one_range_of_several_admits_the_peer() {
    let boundary = TrustBoundary::parse("1", "192.168.0.0/16, 10.0.0.0/24").expect("two parse");
    let source = Source::resolve(&boundary, Some(ip("10.0.0.5")), &xff("198.51.100.7"));
    assert_eq!(source, Source::Attributed(ip("198.51.100.7")));
}

// ---- Reading the pair -----------------------------------------------------

fn names_both_keys(err: &TrustBoundaryError) {
    let text = err.to_string();
    assert!(text.contains("sourceAddress.trustedProxyHops"), "{text}");
    assert!(text.contains("sourceAddress.trustedProxyCidrs"), "{text}");
}

#[test]
fn a_depth_without_a_list_is_refused_naming_both_keys() {
    let err = TrustBoundary::parse("1", "").expect_err("a depth alone is refused");
    assert!(matches!(err, TrustBoundaryError::HalfDeclared), "{err:?}");
    names_both_keys(&err);
}

#[test]
fn a_list_without_a_depth_is_refused_naming_both_keys() {
    let err = TrustBoundary::parse("", "10.0.0.0/24").expect_err("a list alone is refused");
    assert!(matches!(err, TrustBoundaryError::HalfDeclared), "{err:?}");
    names_both_keys(&err);
}

#[test]
fn a_list_beside_zero_hops_is_refused_naming_both_keys() {
    // Zero hops means no proxy, so the list would never be read. A list that is
    // never read looks like a check that runs.
    let err = TrustBoundary::parse("0", "10.0.0.0/24").expect_err("never read, so refused");
    assert!(
        matches!(err, TrustBoundaryError::ListWithoutProxy),
        "{err:?}"
    );
    names_both_keys(&err);
}

#[test]
fn an_entry_that_is_not_a_cidr_is_refused_naming_the_entry() {
    for entry in [
        "10.0.0.0/33",
        "example",
        "10.0.0.5",
        "2001:db8::/129",
        "10.0.0.0/",
        "/24",
        "10.0.0.0/+8",
    ] {
        let err = TrustBoundary::parse("1", entry).expect_err(entry);
        assert!(
            matches!(&err, TrustBoundaryError::NotACidr(e) if e == entry),
            "{entry}: {err:?}"
        );
        assert!(err.to_string().contains(entry), "{err}");
    }
}

#[test]
fn a_range_with_host_bits_set_is_refused_naming_the_entry() {
    let err = TrustBoundary::parse("1", "10.0.0.5/24").expect_err("host bits are refused");
    assert!(
        matches!(&err, TrustBoundaryError::HostBits { entry, .. } if entry == "10.0.0.5/24"),
        "{err:?}"
    );
    assert!(err.to_string().contains("10.0.0.0/24"), "{err}");
}

#[test]
fn ipv4_and_ipv6_ranges_both_parse() {
    let boundary = TrustBoundary::parse("2", "10.0.0.0/24,2001:db8::/32, 192.0.2.0/24")
        .expect("v4 and v6 parse");
    let TrustBoundary::Hops { hops, proxies } = boundary else {
        panic!("a declared pair is Hops");
    };
    assert_eq!(hops, 2);
    assert_eq!(proxies.len(), 3);
}
