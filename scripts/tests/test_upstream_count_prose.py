"""PROSE THAT COUNTS THE GATEWAY'S PEERS MUST NOT SAY "TWO" OR "BOTH" (yaadgaar #596).

The gateway dials FOUR gRPC upstreams (`task`, `iam`, `project`, `tag`) and verifies
SIX peers (those four, NATS and Valkey): `deployment.yaml` mounts one CA bundle per
peer, and the client leaf is presented when any of the six has TLS on. Tag S8 added
`tag`, so a count of THREE upstreams or FIVE peers is stale too and is refused the
same way. The prose
was written when there were two gRPC upstreams. "Both upstreams" and "the CA
bundles `iam` and `task` are verified against" survived the later peers because
nothing reads a comment. The `deployment.yaml` and `values.yaml` comments RENDER
into the manifest an operator diffs, so a stale count there reaches the person
deciding what to enable.

The check is deliberately narrow: it covers the files #596 and #615 named. It is a
regression pin for those sentences and not a claim about every file in the repo.
Comment markers and line wraps are removed first, so a phrase split across two
comment lines is still found.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

FILES = [
    "Cargo.toml",
    "README.md",
    "chart/templates/deployment.yaml",
    "chart/values.yaml",
    "scripts/tests/test_adr_0845_tls_required.py",
    "src/boot/wiring.rs",
    "src/http/tests.rs",
    "src/main.rs",
    "src/rotate.rs",
    "src/upstream/tests.rs",
    "src/upstream/tls.rs",
    "tests/assembly.rs",
    "tests/boot_message.rs",
    "tests/iam_tls.rs",
    "tests/support/mod.rs",
    "tests/upstream_absence.rs",
]

# A count of gRPC upstreams that is not four. One optional word may sit between,
# so "two gRPC upstreams" matches. "both" also covers hops and dials, and "two"
# also covers dials, but "two hops" does not: README.md says "the two hops
# above" for task and iam, which is
# true where it stands (the registry hop is the third).
COUNT = re.compile(
    r"\b(?:both\s+(?:\w+\s+)?(?:upstreams?|hops|dials)"
    r"|(?:two|three)\s+(?:\w+\s+)?(?:upstreams?|dials)"
    r"|(?:two|five)\s+CA\s+bundles"
    r"|five\s+peers"
    r"|presen(?:ts|ted)\s+(?:\w+\s+)?to\s+both)\b",
    re.IGNORECASE,
)
# History is allowed: "once served two upstreams, now five peers" says what WAS true.
HISTORY = re.compile(r"\b(?:once|used to|until|formerly|originally)\b[^.]{0,40}$", re.IGNORECASE)
# The CA bundles verify five peers, not the first two.
CA_PAIR = re.compile(
    r"CA bundles[^.]{0,40}\biam`? and `?task\b|CA bundles[^.]{0,40}\btask`? and `?iam\b",
    re.IGNORECASE,
)
MARKER = re.compile(r"^\s*(?://[!/]?|#)\s?")


def prose(name: str) -> str:
    lines = (MARKER.sub("", line) for line in (REPO / name).read_text().splitlines())
    return re.sub(r"\s+", " ", " ".join(lines))


def count_hits(text: str) -> list[str]:
    return [
        m.group(0)
        for m in COUNT.finditer(text)
        if not HISTORY.search(text[max(0, m.start() - 60) : m.start()])
    ]


@pytest.mark.parametrize(
    ("text", "flagged"),
    [
        ("the two gRPC upstreams", True),
        ("both upstreams cleartext", True),
        ("because both hops are cleartext", True),
        ("both dials are lazy", True),
        ("after the two dials resolve", True),
        ("the two CA bundles it verifies", True),
        ("the one client leaf it presents to both", True),
        ("a leaf presented to both upstreams", True),
        ("the five CA bundles it presents to every peer", True),
        ("the six CA bundles it presents to every peer", False),
        ("this once served two upstreams, now six peers", False),
        ("it used to dial both hops", False),
        ("all three upstreams and every dial", True),
        ("the three gRPC upstreams", True),
        ("it verifies five peers", True),
        ("all four upstreams and every dial", False),
    ],
)
def test_count_matcher(text: str, flagged: bool) -> None:
    """The matcher itself: it catches a qualified count and spares history."""
    assert bool(count_hits(text)) is flagged


@pytest.mark.parametrize("name", FILES)
def test_no_two_upstream_count(name: str) -> None:
    hits = count_hits(prose(name))
    assert not hits, f"{name} miscounts the upstreams: {hits}. There are four gRPC upstreams."


@pytest.mark.parametrize("name", ["README.md", "src/rotate.rs"])
def test_ca_bundles_are_not_only_iam_and_task(name: str) -> None:
    hits = [m.group(0) for m in CA_PAIR.finditer(prose(name))]
    assert not hits, f"{name} says the CA bundles verify only iam and task: {hits}. They verify six peers."


def test_readme_names_the_six_peers_whose_bundles_are_verified() -> None:
    """`CA_PAIR` misses a list that drops `project`, `tag`, NATS or Valkey. Assert the set."""
    (listed,) = re.findall(r"CA bundles it verifies (.+?) against", prose("README.md"))
    peers = {p.strip("` ").lower() for p in re.split(r",| and ", listed) if p.strip("` ")}
    assert peers == {"task", "iam", "project", "tag", "nats", "valkey"}, listed


def test_deployment_mounts_six_ca_bundles() -> None:
    """The count the prose now states: one CA volume per peer, six peers."""
    text = (REPO / "chart/templates/deployment.yaml").read_text()
    mounts = set(re.findall(r"^\s+- name: (\w+)-ca\n\s+mountPath: /var/run/config/\1-ca\n", text, re.M))
    assert mounts == {"task", "iam", "project", "tag", "nats", "valkey"}
