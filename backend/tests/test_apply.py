"""Service commands the live apply runs, recorded instead of executed."""

import pytest

from izzy import config
from izzy.apply import Engine
from izzy.store import CsvStore


@pytest.fixture
def engine(monkeypatch, tmp_path):
    """An Engine over the shipped defaults that applies "live" into tmp paths and
    records every command instead of running it."""
    monkeypatch.setattr(config, "APPLY_LIVE", True)
    monkeypatch.setattr(config, "SSHD_DROPIN_FILE", tmp_path / "00-izzy.conf")
    eng = Engine(store=CsvStore(config_dir=config.CONFIG_DEFAULTS_DIR))
    eng.calls = []
    monkeypatch.setattr(eng, "_run", lambda cmd, what, check=True: eng.calls.append(cmd))
    monkeypatch.setattr(eng, "_live_iface_ips", lambda: {})
    return eng


def _bundle(eng, **settings):
    b = eng.load_bundle()
    b.settings = b.settings.model_copy(update=settings)
    return b


def test_ssh_off_stops_the_socket_too(engine):
    # Ubuntu 24.04 socket-activates sshd: stopping only ssh.service leaves port 22 open (A3).
    engine._apply_ssh(_bundle(engine, ssh_enabled=False))
    assert engine.calls == [["systemctl", "disable", "--now", "ssh.socket", "ssh.service"]]


def test_ssh_on_runs_sshd_as_a_plain_service(engine):
    # The socket ignores ListenAddress, so SSH-on turns it off and runs ssh.service (A3).
    engine._apply_ssh(_bundle(engine, ssh_enabled=True))
    assert engine.calls == [
        ["systemctl", "disable", "--now", "ssh.socket"],
        ["systemctl", "enable", "--now", "ssh.service"],
        ["systemctl", "reload", "ssh.service"],
    ]
    assert config.SSHD_DROPIN_FILE.exists()


@pytest.mark.parametrize("exists", [False, True])
def test_nat64_off_removes_only_an_existing_jool_instance(engine, monkeypatch, exists):
    # Removing a missing instance logs a kernel error on every apply (N10).
    monkeypatch.setattr("izzy.apply.shutil.which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(engine, "_jool_instance_exists", lambda: exists)
    engine._apply_nat64(_bundle(engine, nat64_enabled=False))
    removes = [c for c in engine.calls if c[:3] == ["jool", "instance", "remove"]]
    assert removes == ([["jool", "instance", "remove", config.JOOL_INSTANCE]] if exists else [])
