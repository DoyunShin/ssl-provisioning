"""Tests for sslpv.services.setup."""

from pathlib import Path
from typing import Callable, List

import pytest

import sslpv.services.setup as setup
import sslpv.utils.interactive as interactive
from sslpv.services.setup import (
    build_service_unit,
    resolve_sslpv_executable,
    run_setup,
    service_unit_path,
)


def make_fake_prompt(answers: List[str]) -> Callable[[str], str]:
    """Build a fake ``_prompt`` replacement that returns successive canned answers.

    Args:
        answers(list[str]): Canned answers returned in order, one per call.

    Return:
        fake_prompt(callable): A function with the same signature as ``_prompt``.
    """
    queue = iter(answers)

    def fake_prompt(text: str) -> str:
        return next(queue)

    return fake_prompt


class TestBuildServiceUnit:
    """Tests for build_service_unit()."""

    def test_system_scope_contents(self) -> None:
        unit = build_service_unit("/usr/bin/sslpv", "/etc/sslpv/config.json", "system")
        assert "WantedBy=multi-user.target" in unit
        assert "ExecStart=/usr/bin/sslpv server --config /etc/sslpv/config.json" in unit
        assert "/etc/sslpv/config.json" in unit

    def test_user_scope_contents(self) -> None:
        unit = build_service_unit("/usr/bin/sslpv", "/etc/sslpv/config.json", "user")
        assert "WantedBy=default.target" in unit

    def test_bad_scope_raises(self) -> None:
        with pytest.raises(ValueError):
            build_service_unit("/usr/bin/sslpv", "/etc/sslpv/config.json", "bogus")

    def test_newline_injection_in_config_path_raises(self) -> None:
        with pytest.raises(ValueError):
            build_service_unit(
                "/usr/bin/sslpv", "/etc/x\nExecStart=/bin/evil", "system"
            )

    def test_nul_injection_in_config_path_raises(self) -> None:
        with pytest.raises(ValueError):
            build_service_unit("/usr/bin/sslpv", "/etc/x\x00evil", "system")

    def test_exec_path_with_space_is_quoted(self) -> None:
        unit = build_service_unit(
            "/opt/my sslpv/sslpv", "/etc/sslpv/config.json", "system"
        )
        assert '"/opt/my sslpv/sslpv"' in unit


class TestServiceUnitPath:
    """Tests for service_unit_path()."""

    def test_system_scope_path(self) -> None:
        assert service_unit_path("system") == Path("/etc/systemd/system/sslpv.service")

    def test_user_scope_path(self) -> None:
        path = service_unit_path("user")
        assert str(path).endswith(".config/systemd/user/sslpv.service")


class TestResolveSslpvExecutable:
    """Tests for resolve_sslpv_executable()."""

    def test_uses_shutil_which_result(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(setup.shutil, "which", lambda name: "/fake/sslpv")
        assert resolve_sslpv_executable() == "/fake/sslpv"


class TestRunSetup:
    """Tests for run_setup()."""

    def test_happy_path_writes_unit_and_skips_enable(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        unit_path = tmp_path / "sslpv.service"

        monkeypatch.setattr(
            interactive, "_prompt", make_fake_prompt(["", "", "", "y"])
        )
        monkeypatch.setattr(setup.os, "geteuid", lambda: 1000)
        monkeypatch.setattr(setup, "service_unit_path", lambda scope: unit_path)
        monkeypatch.setattr(setup.shutil, "which", lambda name: None)

        exit_code = run_setup()

        assert exit_code == 0
        assert unit_path.exists()
        assert "WantedBy=default.target" in unit_path.read_text(encoding="utf-8")

    def test_system_scope_without_root_aborts(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        unit_path = tmp_path / "sslpv.service"

        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["1"]))
        monkeypatch.setattr(setup.os, "geteuid", lambda: 1000)
        monkeypatch.setattr(setup, "service_unit_path", lambda scope: unit_path)

        exit_code = run_setup()

        assert exit_code == 1
        assert not unit_path.exists()
