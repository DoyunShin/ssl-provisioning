"""Interactive registration of the sslpv server as a systemd service.

``sslpv setup`` walks the user through installing a systemd unit that runs
``sslpv server --config ...`` (rclone-style: numbered prompts with sane
defaults). This module must remain importable on a base/client-only install:
it uses only the standard library plus ``sslpv.utils.*``.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

from sslpv.utils.interactive import ask, ask_choice, ask_yes_no
from sslpv.utils.logging import print_message, setup_logging

logger = setup_logging(name="sslpv.setup")

_SERVICE_NAME = "sslpv.service"
_DEFAULT_CONFIG_PATH = "/etc/sslpv/config.json"


def resolve_sslpv_executable() -> str:
    """Best-effort discovery of the installed ``sslpv`` executable path.

    Return:
        path(str): Absolute path to the ``sslpv`` executable, or the literal
            string ``"sslpv"`` when it cannot be located.
    """
    found = shutil.which("sslpv")
    if found:
        return found

    argv0 = sys.argv[0]
    if os.path.basename(argv0) == "sslpv" and os.path.exists(argv0):
        return os.path.abspath(argv0)

    colocated = os.path.join(os.path.dirname(sys.executable), "sslpv")
    if os.path.exists(colocated):
        return colocated

    return "sslpv"


def _validate_unit_value(value: str, label: str) -> str:
    """Guard a value against systemd unit-file line-injection characters."""
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"{label} must not contain newline/carriage-return/NUL")
    return value


def _systemd_quote(value: str) -> str:
    """Double-quote and backslash-escape a value if it needs shell-style quoting."""
    needs_quoting = any(c.isspace() for c in value) or any(c in value for c in "\"'\\$%;")
    if not needs_quoting:
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_service_unit(exec_path: str, config_path: str, scope: str) -> str:
    """Render the contents of the sslpv systemd unit file.

    Args:
        exec_path(str): Path to the sslpv executable.
        config_path(str): Path to the server config JSON file.
        scope(str): Install scope, either ``"system"`` or ``"user"``.

    Return:
        unit_text(str): The full contents of the systemd unit file.

    Raises:
        ValueError: If ``scope`` is not ``"system"`` or ``"user"``, or if
            ``exec_path``/``config_path`` contain unit-file line-injection
            characters.
    """
    if scope not in ("system", "user"):
        raise ValueError(f"scope must be 'system' or 'user', got {scope!r}")

    _validate_unit_value(exec_path, "exec_path")
    _validate_unit_value(config_path, "config_path")

    exec_start = f"{_systemd_quote(exec_path)} server --config {_systemd_quote(config_path)}"
    wanted_by = "multi-user.target" if scope == "system" else "default.target"

    sections = [
        "[Unit]\n"
        "Description=sslpv SSL certificate provisioning server\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n",
        f"[Service]\n"
        f"Type=simple\n"
        f"ExecStart={exec_start}\n"
        f"Restart=on-failure\n"
        f"RestartSec=5\n"
        f"NoNewPrivileges=true\n"
        f"PrivateTmp=true\n",
        f"[Install]\n"
        f"WantedBy={wanted_by}\n",
    ]
    return "\n".join(sections)


def service_unit_path(scope: str) -> Path:
    """Return the filesystem path where the unit file should be written.

    Args:
        scope(str): Install scope, either ``"system"`` or ``"user"``.

    Return:
        path(pathlib.Path): Destination path for the systemd unit file.
    """
    if scope == "system":
        return Path("/etc/systemd/system") / _SERVICE_NAME
    return Path.home() / ".config" / "systemd" / "user" / _SERVICE_NAME


def _write_unit_file(path: Path, content: str) -> None:
    """Write the unit file to disk with 0644 permissions, creating parent dirs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o644)


def _run_systemctl(scope: str, *cmd: str) -> int:
    """Run a systemctl subcommand for the given scope and return its exit code."""
    full = ["systemctl"] + (["--user"] if scope == "user" else []) + list(cmd)
    result = subprocess.run(full)
    return result.returncode


def run_setup() -> int:
    """Run the interactive ``sslpv setup`` flow to register the systemd service.

    Prompts for install scope, executable path, and config path, previews the
    generated unit file, then writes it and optionally enables/starts it.

    Return:
        exit_code(int): 0 on success, non-zero if the user aborted or an error
            occurred.
    """
    print_message("sslpv setup - register the server as a systemd service", "fg:ansicyan")

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    default_scope_index = 0 if is_root else 1

    scope_index = ask_choice(
        "Install the service unit as:",
        [
            "system unit (/etc/systemd/system, needs root)",
            "user unit (~/.config/systemd/user)",
        ],
        default_index=default_scope_index,
    )
    scope = "system" if scope_index == 0 else "user"

    if scope == "system" and not is_root:
        print_message(
            "Error: a system unit requires root. Re-run with sudo, or choose the user unit.",
            "fg:ansired",
        )
        return 1

    exec_path = ask("Path to the sslpv executable", resolve_sslpv_executable())
    config_path = ask("Path to the server config JSON", _DEFAULT_CONFIG_PATH)

    unit_text = build_service_unit(exec_path, config_path, scope)
    unit_path = service_unit_path(scope)

    print_message(f"\nUnit file to write at {unit_path}:", "fg:ansicyan")
    print_message(unit_text)

    if not ask_yes_no(f"Write this unit file to {unit_path}?", default=True):
        print_message("Aborted; no changes made.", "fg:ansiyellow")
        return 1

    try:
        _write_unit_file(unit_path, unit_text)
    except OSError as exc:
        print_message(f"Error: could not write unit file: {exc}", "fg:ansired")
        return 1
    print_message(f"[OK] Wrote {unit_path}", "fg:ansigreen")

    if not os.path.exists(config_path):
        print_message(
            f"Note: config file {config_path} does not exist yet. Create it with: sslpv config",
            "fg:ansiyellow",
        )

    if shutil.which("systemctl") is None:
        prefix = "systemctl " + ("--user " if scope == "user" else "")
        print_message(
            "systemctl not found; skipping enable/start. Run these once systemd is "
            "available:",
            "fg:ansiyellow",
        )
        print_message(f"  {prefix}daemon-reload")
        print_message(f"  {prefix}enable --now {_SERVICE_NAME}")
        return 0

    if ask_yes_no("Reload systemd and enable+start the service now?", default=True):
        rc = _run_systemctl(scope, "daemon-reload")
        if rc == 0:
            rc = _run_systemctl(scope, "enable", "--now", _SERVICE_NAME)
        if rc != 0:
            print_message(f"Error: systemctl exited with code {rc}.", "fg:ansired")
            return rc
        print_message("[OK] Service enabled and started.", "fg:ansigreen")
        if scope == "user":
            print_message(
                "Tip: run 'loginctl enable-linger' so the user service runs without an "
                "active login.",
                "fg:ansiyellow",
            )
    else:
        prefix = "systemctl " + ("--user " if scope == "user" else "")
        print_message("Run these to enable the service:", "fg:ansicyan")
        print_message(f"  {prefix}daemon-reload")
        print_message(f"  {prefix}enable --now {_SERVICE_NAME}")

    return 0
