"""CSV store: stable id assignment and byte-stable round-trips."""

import shutil

from izzy import config
from izzy.models import Rule
from izzy.store import CsvStore

HEADER = "id,interface,direction,family,action,source,destination,protocol,dest_port,state,enabled,log,locked,auto,description"


def _store(tmp_path) -> CsvStore:
    d = tmp_path / "config"
    d.mkdir()
    for f in config.CONFIG_DEFAULTS_DIR.iterdir():
        if f.is_file():
            shutil.copy2(f, d / f.name)
    s = CsvStore(config_dir=d)
    s.reset_hwm()
    return s


def test_round_trip_preserves_order_and_columns(tmp_path):
    s = _store(tmp_path)
    rules = s.load_rules()
    s.save_rules(rules)
    text = (tmp_path / "config" / "rules.csv").read_text()
    assert text.splitlines()[0] == HEADER
    assert [r.id for r in s.load_rules()] == [r.id for r in rules]
    assert ",true," in text and ",false," in text  # bools serialise lowercase


def test_ids_are_monotonic_and_never_reused(tmp_path):
    s = _store(tmp_path)
    id1 = s.next_rule_id()
    assert id1 == "r-0100"  # past the deny's r-0099

    rules = s.load_rules()
    rules.insert(-1, Rule(id=id1, interface="LAN", action="drop"))
    s.save_rules(rules)

    id2 = s.next_rule_id()
    assert id2 == "r-0101"

    # delete the highest real rule; its id must never be handed out again
    s.save_rules([r for r in s.load_rules() if r.id != id1])
    id3 = s.next_rule_id()
    assert id3 == "r-0102"
    assert id3 != id1
