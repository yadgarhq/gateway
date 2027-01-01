"""PROSE THAT COUNTS THE GATEWAY'S PEERS MUST NOT SAY "TWO" OR "BOTH" (yaadgaar #596).

The gateway dials TWELVE gRPC upstreams (`task`, `iam`, `project`, `tag`,
`memory`, `block`, `agent-prompt` and the optional `wiki`, `queue`, `audit`,
`adr` and `recall`) and verifies FOURTEEN peers (those twelve, NATS and
Valkey): `deployment.yaml` mounts one CA bundle per peer, and the client leaf
is presented when any of the fourteen has TLS on. Tag S8 added `tag`, memory
M6 added `memory`, wiki W6 added `wiki`, queue QU8 added `queue`, block B6
added `block`, agent-prompt AP6 added `agent-prompt`, audit AU10 added
`audit`, adr S7 added `adr` and recall R5 added `recall`, so a count of THREE,
FOUR, FIVE, SIX, SEVEN, EIGHT, NINE, TEN or ELEVEN upstreams, or FIVE, SIX,
SEVEN, EIGHT, NINE, TEN, ELEVEN, TWELVE or THIRTEEN peers, is stale too and is
refused the same way. The prose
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
    "scripts/tests/test_nats_tls_contract.py",
    "src/boot/wiring.rs",
    "src/boot/wiring/adr.rs",
    "src/boot/wiring/agent_prompt.rs",
    "src/boot/wiring/audit.rs",
    "src/boot/wiring/queue.rs",
    "src/boot/wiring/recall.rs",
    "src/http.rs",
    "src/http/gate.rs",
    "src/http/tests.rs",
    "src/invalidate/tests.rs",
    "src/invalidate/transport.rs",
    "src/boot/wiring/upstreams.rs",
    "src/main.rs",
    "src/rotate.rs",
    "src/rotate/watch_set.rs",
    "src/upstream.rs",
    "src/upstream/tests.rs",
    "src/upstream/tls.rs",
    "tests/assembly.rs",
    "tests/boot_message.rs",
    "tests/chart_upstream_ports.rs",
    "tests/iam_tls.rs",
    "tests/support/mod.rs",
    "tests/upstream_absence.rs",
]

# A count of gRPC upstreams that is not twelve. One optional word may sit between,
# so "two gRPC upstreams" matches. "both" also covers hops and dials, and "two"
# also covers dials, but "two hops" does not: README.md says "the two hops
# above" for task and iam, which is
# true where it stands (the registry hop is the third). "three gRPC hops" is
# stale since tag S8, so "three" covers hops too; "four" upstreams, dials or
# gRPC hops is stale since memory M6, "five" since wiki W6, "six" since queue
# QU8, "seven" since block B6, "eight" since agent-prompt AP6, "nine" since
# audit AU10, "ten" since adr S7 and "eleven" since recall R5. "the four `/admin/*-tag` routes", "the four
# curation verbs", "the five memory tools" and "the five block tools" stay
# legal: they count routes and tools, not upstreams.
#
# THE ADMINISTRATIVE VERBS ARE COUNTED THE SAME WAY: tag S8 made them nine and
# audit AU10 ten, so "nine administrative endpoints" or "the nine
# `POST /admin/*` verbs" is stale.
# "the four curation verbs" stays legal: it counts the tag verbs alone.
COUNT = re.compile(
    r"\b(?:both\s+(?:\w+\s+)?(?:upstreams?|hops|dials)"
    r"|(?:two|three|four|five|six|seven|eight|nine|ten|eleven)\s+(?:\w+\s+)?(?:upstreams?|dials)"
    r"|three\s+(?:\w+\s+)?hops"
    r"|(?:four|five|six|seven|eight|nine|ten|eleven)\s+(?:gRPC\s+)?hops"
    r"|(?:four|five|six|seven|eight|nine)\s+(?:\w+\s+)?administrative"
    r"|(?:four|five|six|seven|eight|nine)\s+`?(?:POST\s+)?/admin/\*`?\s+verbs"
    r"|(?:two|five|six|seven|eight|nine|ten|eleven|twelve|thirteen)\s+CA\s+bundles"
    r"|(?:five|six|seven|eight|nine|ten|eleven|twelve|thirteen)\s+peers"
    r"|presen(?:ts|ted)\s+(?:\w+\s+)?to\s+both)\b",
    re.IGNORECASE,
)
# History is allowed: "once served two upstreams, now fourteen peers" says what WAS true.
HISTORY = re.compile(r"\b(?:once|used to|until|formerly|originally)\b[^.]{0,40}$", re.IGNORECASE)
# The CA bundles verify fourteen peers, not the first two.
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
        ("the six CA bundles it presents to every peer", True),
        ("the seven CA bundles it presents to every peer", True),
        ("the eight CA bundles it presents to every peer", True),
        ("the nine CA bundles it presents to every peer", True),
        ("the ten CA bundles it presents to every peer", True),
        ("the eleven CA bundles it presents to every peer", True),
        ("the twelve CA bundles it presents to every peer", True),
        ("the thirteen CA bundles it presents to every peer", True),
        ("the fourteen CA bundles it presents to every peer", False),
        ("this once served two upstreams, now fourteen peers", False),
        ("all four upstreams and every dial", True),
        ("the four dials are lazy", True),
        ("the SAME parser the four gRPC hops use", True),
        ("it verifies six peers", True),
        ("all five upstreams and every dial", True),
        ("all six upstreams and every dial", True),
        ("all seven upstreams and every dial", True),
        ("all eight upstreams and every dial", True),
        ("all nine upstreams and every dial", True),
        ("all ten upstreams and every dial", True),
        ("all eleven upstreams and every dial", True),
        ("all twelve upstreams and every dial", False),
        ("the SAME parser the five gRPC hops use", True),
        ("the SAME parser the six gRPC hops use", True),
        ("the SAME parser the seven gRPC hops use", True),
        ("the SAME parser the eight gRPC hops use", True),
        ("the SAME parser the nine gRPC hops use", True),
        ("the SAME parser the ten gRPC hops use", True),
        ("the SAME parser the eleven gRPC hops use", True),
        ("the SAME parser the twelve gRPC hops use", False),
        ("it verifies seven peers", True),
        ("it verifies eight peers", True),
        ("it verifies nine peers", True),
        ("it verifies ten peers", True),
        ("it verifies eleven peers", True),
        ("it verifies twelve peers", True),
        ("it verifies thirteen peers", True),
        ("it verifies fourteen peers", False),
        ("the recall tool", False),
        ("the five adr tools", False),
        ("the seven agent-prompt tools", False),
        ("the five memory tools", False),
        ("the five block tools", False),
        ("the four `/admin/*-tag` routes", False),
        ("it used to dial both hops", False),
        ("all three upstreams and every dial", True),
        ("the three gRPC upstreams", True),
        ("it verifies five peers", True),
        ("the SAME parser the three gRPC hops use", True),
        ("THE THREE KNOWN UPSTREAMS ARE FOUND", True),
        ("the two credential endpoints, the five administrative ones", True),
        ("the five `POST /admin/*` verbs are the non-MCP paths", True),
        ("for the five `/admin/*` verbs, per client address", True),
        ("the four administrative endpoints", True),
        ("the nine administrative endpoints are nine labels", True),
        ("the nine `POST /admin/*` verbs", True),
        ("the ten administrative endpoints are ten labels", False),
        ("the ten `POST /admin/*` verbs", False),
        ("the four curation verbs", False),
    ],
)
def test_count_matcher(text: str, flagged: bool) -> None:
    """The matcher itself: it catches a qualified count and spares history."""
    assert bool(count_hits(text)) is flagged


@pytest.mark.parametrize("name", FILES)
def test_no_two_upstream_count(name: str) -> None:
    hits = count_hits(prose(name))
    assert not hits, f"{name} miscounts the upstreams: {hits}. There are twelve gRPC upstreams and ten administrative verbs."


@pytest.mark.parametrize("name", ["README.md", "src/rotate.rs"])
def test_ca_bundles_are_not_only_iam_and_task(name: str) -> None:
    hits = [m.group(0) for m in CA_PAIR.finditer(prose(name))]
    assert not hits, f"{name} says the CA bundles verify only iam and task: {hits}. They verify fourteen peers."


def test_readme_names_the_fourteen_peers_whose_bundles_are_verified() -> None:
    """`CA_PAIR` misses a list that drops `project`, `tag`, `memory`, `wiki`, `queue`, `block`, `agent-prompt`, `audit`, `adr`, `recall`, NATS or Valkey. Assert the set."""
    (listed,) = re.findall(r"CA bundles it verifies (.+?) against", prose("README.md"))
    peers = {p.strip("` ").lower() for p in re.split(r",| and ", listed) if p.strip("` ")}
    assert peers == {
        "task", "iam", "project", "tag", "memory", "wiki", "queue", "block", "agent-prompt", "audit", "adr",
        "recall", "nats", "valkey",
    }, listed


def test_deployment_mounts_fourteen_ca_bundles() -> None:
    """The count the prose now states: one CA volume per peer, fourteen peers."""
    text = (REPO / "chart/templates/deployment.yaml").read_text()
    mounts = set(re.findall(r"^\s+- name: ([\w-]+)-ca\n\s+mountPath: /var/run/config/\1-ca\n", text, re.M))
    assert mounts == {
        "task", "iam", "project", "tag", "memory", "wiki", "queue", "block", "agent-prompt", "audit", "adr",
        "recall", "nats", "valkey",
    }


ORDINAL = r"(?:first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|eleventh|twelfth|thirteenth|fourteenth|fifteenth|sixteenth|seventeenth|last|\d+(?:st|nd|rd|th))"
CARDINAL = r"(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|\d+)"
# A watch-set member is named, never numbered (yaadgaar #1436 item 5, #619): the
# ordinal drifted every time an upstream was added. "MEMBER NINE", "MEMBERS NINE
# AND ELEVEN", "THE ELEVENTH (adr S7)", "the third's reason" and "SEVENTEEN ARGUMENTS" are the shapes
# that went stale; the upstream count ("the eleven gRPC upstreams") is not.
MEMBER_NUMBER = re.compile(
    rf"\bmembers? {CARDINAL}\b|\bthe {ORDINAL}(?: \(|'s\b| upstream\b)|\b{CARDINAL} arguments\b|\bis the {ORDINAL}\b",
    re.I,
)


def test_watch_set_names_its_members_instead_of_numbering_them() -> None:
    hits = [m.group(0) for m in MEMBER_NUMBER.finditer(prose("src/rotate/watch_set.rs"))]
    assert not hits, f"watch_set.rs numbers its members: {hits}. Name the member (`broker`, `valkey`, ...) so the next upstream does not make it stale."
