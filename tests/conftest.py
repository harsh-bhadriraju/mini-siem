from pathlib import Path

import pytest

from minisiem.parsers import parse_log
from minisiem.rules import load_rules
from minisiem.samples import write_samples
from minisiem.store import Store

RULES = Path(__file__).parents[1] / "config" / "rules.toml"


@pytest.fixture
def rules():
    return load_rules(RULES)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "test.db")


@pytest.fixture
def loaded(store, rules, tmp_path):
    """A store with the sample day loaded and analyzed."""
    for path in write_samples(tmp_path / "logs"):
        result = parse_log(path.read_text().splitlines())
        assert not result.skipped
        store.add_events(result.events)
    store.run_detection(rules)
    return store
