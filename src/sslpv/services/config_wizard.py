"""Interactive wizard that builds a server config.json (``sslpv config``).

rclone-style sequential prompts collect the fields required by the server
configuration and write them to a JSON file. This module must remain usable
on a base/client-only install, so it imports only the standard library and
``sslpv.utils.*`` -- never ``sslpv.models.config`` or any server-only
dependency (fastapi, uvicorn, pydantic).
"""

import json
import os
import secrets
import string
from typing import Optional

from sslpv.utils.interactive import ask, ask_yes_no
from sslpv.utils.logging import print_message, setup_logging

logger = setup_logging(name="sslpv.config_wizard")

_DEFAULT_OUTPUT = "config.json"
_DEFAULT_FULLCHAIN = "/etc/letsencrypt/live/example.com/fullchain.pem"
_DEFAULT_PRIVKEY = "/etc/letsencrypt/live/example.com/privkey.pem"
_DEFAULT_HOST = "0.0.0.0"
_DEFAULT_PORT = 1243
_MIN_KEY_LENGTH = 64


def generate_api_key(length: int = 64) -> str:
    """Generate a cryptographically strong random API key.

    The result contains only ASCII letters and digits and is guaranteed to
    include at least one uppercase letter, one lowercase letter, and one
    digit. Lengths below ``_MIN_KEY_LENGTH`` are clamped up to it.

    Args:
        length(int): Desired key length. Clamped to ``_MIN_KEY_LENGTH`` if lower.

    Return:
        key(str): Randomly generated API key of length ``max(length, _MIN_KEY_LENGTH)``.
    """
    if length < _MIN_KEY_LENGTH:
        length = _MIN_KEY_LENGTH
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits
    chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    chars.extend(secrets.choice(alphabet) for _ in range(length - 3))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def build_config_dict(
    fullchain: str,
    privkey: str,
    apikeys: list[str],
    host: str,
    port: int,
    server_certfile: Optional[str],
    server_keyfile: Optional[str],
    trusted_proxies: list[str],
) -> dict:
    """Assemble the server config dict in the canonical field order.

    Args:
        fullchain(str): Path to the PEM fullchain certificate file served to clients.
        privkey(str): Path to the PEM private key file served to clients.
        apikeys(list[str]): List of authorized API keys.
        host(str): Host address to bind.
        port(int): Port to bind.
        server_certfile(str, optional): Path to the TLS certificate for the server itself.
        server_keyfile(str, optional): Path to the TLS private key for the server itself.
        trusted_proxies(list[str]): IP addresses of trusted reverse proxies.

    Return:
        config(dict): Config dict with keys in canonical order matching ``ServerConfig``.
    """
    return {
        "fullchain": fullchain,
        "privkey": privkey,
        "apikeys": apikeys,
        "host": host,
        "port": port,
        "server_certfile": server_certfile,
        "server_keyfile": server_keyfile,
        "trusted_proxies": trusted_proxies,
    }


def _ask_key_length() -> int:
    """Prompt for the auto-generated API key length, re-asking until valid."""
    while True:
        raw = ask("Auto-generated API key length", str(_MIN_KEY_LENGTH))
        try:
            length = int(raw)
        except ValueError:
            length = None
        if length is not None and length >= _MIN_KEY_LENGTH:
            return length
        print_message(f"Enter an integer >= {_MIN_KEY_LENGTH}.", "fg:ansiyellow")


def _collect_apikeys() -> list[str]:
    """Prompt for one auto-generated API key plus any additional keys."""
    length = _ask_key_length()
    first = generate_api_key(length)
    print_message(f"Generated a strong API key: {first}", "fg:ansigreen")
    print_message(
        "Save this key now; the client needs it to authenticate.", "fg:ansiyellow"
    )
    keys = [first]
    while ask_yes_no("Add another API key?", default=False):
        entry = ask("API key (leave blank to auto-generate)", "")
        if not entry:
            keys.append(generate_api_key(length))
        else:
            keys.append(entry)
    return keys


def _write_config(path: str, data: dict) -> None:
    """Write ``data`` as pretty-printed JSON to ``path`` with mode 0600."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    os.chmod(path, 0o600)


def run_config() -> int:
    """Run the interactive wizard that builds a server config.json.

    Return:
        exit_code(int): 0 on success, 1 if the user aborted or the file
            could not be written.
    """
    print_message("sslpv config - build a server config.json", "fg:ansicyan")

    output_path = ask("Output path for the config file", _DEFAULT_OUTPUT)
    if os.path.exists(output_path) and not ask_yes_no(
        f"{output_path} exists. Overwrite?", default=False
    ):
        print_message("Aborted; no changes made.", "fg:ansiyellow")
        return 1

    fullchain = ask("Path to the fullchain certificate", _DEFAULT_FULLCHAIN)
    privkey = ask("Path to the private key", _DEFAULT_PRIVKEY)

    apikeys = _collect_apikeys()

    host = ask("Bind host", _DEFAULT_HOST)

    while True:
        raw = ask("Bind port", str(_DEFAULT_PORT))
        try:
            port = int(raw)
        except ValueError:
            port = None
        if port is not None and 1 <= port <= 65535:
            break
        print_message("Enter a valid port between 1 and 65535.", "fg:ansiyellow")

    if ask_yes_no(
        "Use a separate TLS identity cert/key for the server "
        "(instead of the distributed pair)?",
        default=False,
    ):
        server_certfile = ask("Server TLS certificate path", "") or None
        server_keyfile = ask("Server TLS key path", "") or None
    else:
        server_certfile = None
        server_keyfile = None

    proxies_raw = ask(
        "Trusted proxy IPs for X-Forwarded-For (comma-separated, blank for none)", ""
    )
    trusted_proxies = [p.strip() for p in proxies_raw.split(",") if p.strip()]

    config = build_config_dict(
        fullchain,
        privkey,
        apikeys,
        host,
        port,
        server_certfile,
        server_keyfile,
        trusted_proxies,
    )

    preview = dict(config)
    preview["apikeys"] = [f"{k[:4]}... ({len(k)} chars)" for k in apikeys]
    print_message("\nConfiguration to write:", "fg:ansicyan")
    print_message(json.dumps(preview, indent=2))

    if not ask_yes_no(f"Write config to {output_path}?", default=True):
        print_message("Aborted; no changes made.", "fg:ansiyellow")
        return 1

    try:
        _write_config(output_path, config)
    except OSError as exc:
        print_message(f"Error: could not write config: {exc}", "fg:ansired")
        return 1
    print_message(f"[OK] Wrote {output_path} (mode 0600).", "fg:ansigreen")

    for path, label in ((fullchain, "fullchain"), (privkey, "privkey")):
        if not os.path.exists(path):
            print_message(
                f"Note: {label} path does not exist yet: {path}", "fg:ansiyellow"
            )

    return 0
