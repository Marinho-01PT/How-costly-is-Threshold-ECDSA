"""The diagrams in docs/diagrams/ must match the code (scripts/diagrams.py)."""
import importlib.util
from pathlib import Path

import pytest

from twoparty import lab
from twoparty.config import Config

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("diagrams", ROOT / "scripts" / "diagrams.py")
diagrams = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diagrams)


def real_messages(cfg: Config) -> list[tuple[str, list[str]]]:
    """Direction and keys of every message of one real signature on the toy
    curve, without restarts (delta, r or s = 0 happens there now and then)."""
    for _ in range(20):
        t = lab.study(cfg, "toy", "diagram check")
        msgs = [("A>B" if e["party"] == "alice" else "B>A", sorted(e["keys"]))
                for e in t["events"] if e["kind"] == "message"]
        if len(msgs) == 2 + {"sequential": 14, "batched": 4}[cfg.flow]:
            return msgs
    pytest.fail("every run restarted")


@pytest.mark.parametrize("name,cfg", [("signing-sequential", Config()),
                                      ("signing-batched", Config(flow="batched"))])
def test_sequence_diagram_matches_the_protocol(name, cfg):
    drawn = [(d, sorted(k)) for d, k in diagrams.messages(diagrams.FLOWS[name][1])]
    assert drawn == real_messages(cfg)


def test_mta_diagram_matches_one_mta():
    drawn = [(d, sorted(k)) for d, k in diagrams.messages(diagrams.FLOWS["mta"][1])]
    assert drawn == real_messages(Config())[4:6]   # after setup and the two Gammas


def test_every_module_is_in_the_architecture():
    edges = diagrams.component_edges()          # fails if a module is missing
    assert ("protocol", "mta") in edges and ("mta", "paillier") in edges
    assert not any(b == "wallet" for a, b in edges if a == "protocol")


def test_committed_sources_are_up_to_date(tmp_path):
    """Run scripts/diagrams.sh after changing the code or the diagrams."""
    diagrams.main(["--out", str(tmp_path)])
    for f in tmp_path.iterdir():
        committed = ROOT / "docs" / "diagrams" / f.name
        assert committed.exists() and committed.read_text() == f.read_text(), f.name
