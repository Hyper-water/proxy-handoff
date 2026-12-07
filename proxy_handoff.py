"""Keep one local proxy address while changing the upstream route."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import tomllib
from urllib.parse import urlsplit


LOOPBACK = "127.0.0.1"
GROUP = "handoff"
WAITING = "waiting"
CONTROL_ERRORS = (OSError, http.client.HTTPException, RuntimeError)


@dataclass(frozen=True)
class Upstream:
    scheme: str
    host: str
    port: int

    @property
    def url(self):
        scheme = "socks5h" if self.scheme == "socks5" else self.scheme
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{scheme}://{host}:{self.port}"


@dataclass(frozen=True)
class Probe:
    url: str
    expected: tuple[int, ...] = (200, 204)
    timeout: int = 6
    ca_file: Path | None = None


@dataclass(frozen=True)
class Config:
    port: int
    control_port: int
    probe: Probe
    upstreams: dict[str, Upstream]

    @property
    def endpoint(self):
        return Upstream("http", LOOPBACK, self.port)


@dataclass(frozen=True)
class ProbeResult:
    stage: str
    detail: str

    @property
    def ok(self):
        return self.stage == "ok"


@dataclass(frozen=True)
class SwitchResult:
    applied: bool
    detail: str


def route_tag(name):
    return WAITING if name is None else f"upstream-{name}"


def route_label(name):
    return name if name is not None else "waiting for an upstream"


def validated_port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Ports must be integers from 1 to 65535.")
    return value


def load_config(path):
    with path.open("rb") as file:
        data = tomllib.load(file)
    listeners = data.get("listener", {})
    port = validated_port(listeners.get("port", 17894))
    control_port = validated_port(listeners.get("control_port", 17895))
    if port == control_port:
        raise ValueError("The relay and controller ports must be distinct.")

    check = data.get("probe", {})
    url = check.get("url", "https://example.com/")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.fragment:
        raise ValueError("The probe URL must be HTTPS, with no credentials or fragment.")
    timeout = check.get("timeout_seconds", 6)
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise ValueError("The probe timeout must be an integer from 1 to 60 seconds.")
    expected = check.get("expected_status", [200, 204])
    if not isinstance(expected, list) or not expected or any(
        type(code) is not int or not 100 <= code <= 599 for code in expected
    ):
        raise ValueError("expected_status must be a nonempty array of HTTP status codes.")
    ca_file = path.parent / check["ca_file"] if "ca_file" in check else None

    upstreams = {}
    for name, values in data.get("upstreams", {}).items():
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}", name):
            raise ValueError("Use letters, digits, dots, underscores or hyphens for upstream names.")
        endpoint = urlsplit(values.get("url", ""))
        if (endpoint.scheme not in {"http", "socks5"} or not endpoint.hostname
                or endpoint.username is not None or endpoint.path not in {"", "/"}
                or endpoint.query or endpoint.fragment or endpoint.port is None):
            raise ValueError(f"{name}: expected http://host:port or socks5://host:port.")
        upstream_port = validated_port(endpoint.port)
        if upstream_port in {port, control_port}:
            raise ValueError(f"{name}: choose an upstream port distinct from the relay and controller ports.")
        upstreams[name] = Upstream(endpoint.scheme, endpoint.hostname, upstream_port)
    if not upstreams:
        raise ValueError("Configure at least one upstream.")
    return Config(port, control_port, Probe(url, tuple(expected), timeout, ca_file), upstreams)


def probe(curl, upstream, check):
    try:
        with socket.create_connection((upstream.host, upstream.port), timeout=check.timeout):
            pass
    except OSError:
        return ProbeResult("tcp", "cannot reach the proxy host or port")

    command = [
        curl, "--disable", "--silent", "--show-error", "--globoff", "--noproxy", "",
        "--proxy", upstream.url, "--proto", "=https", "--connect-timeout",
        str(check.timeout), "--max-time", str(check.timeout),
        "--output", os.devnull, "--write-out", "%{http_connect} %{http_code}",
    ]
    if check.ca_file:
        command.extend(["--cacert", str(check.ca_file)])
    result = subprocess.run(
        [*command, "--", check.url], capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=check.timeout + 5,
    )
    codes = result.stdout.split()
    connect, status = map(int, codes) if len(codes) == 2 and all(x.isdigit() for x in codes) else (0, 0)
    if status and result.returncode == 0:
        stage = "ok" if status in check.expected else "http-status"
        return ProbeResult(stage, f"target returned HTTP {status}")
    if (connect and connect != 200) or result.returncode == 97:
        return ProbeResult("proxy", f"proxy refused the tunnel (CONNECT {connect or '-'}, curl {result.returncode})")
    if result.returncode in {35, 51, 58, 60, 77, 83, 90, 91}:
        return ProbeResult("tls", f"TLS handshake or certificate failure (curl {result.returncode})")
    if result.returncode == 28:
        return ProbeResult("https-timeout" if connect == 200 else "timeout",
                           "HTTPS probe timed out")
    return ProbeResult("transport", f"connection failed (curl {result.returncode})")


class Relay:
    def __init__(self, config, sing_box, curl):
        self.config = config
        self.sing_box = sing_box
        self.curl = curl
        self.secret = secrets.token_urlsafe(32)

    def engine_config(self, initial):
        outbounds = [{"type": "block", "tag": WAITING}]
        for name, upstream in self.config.upstreams.items():
            entry = {"type": "http" if upstream.scheme == "http" else "socks",
                     "tag": route_tag(name), "server": upstream.host, "server_port": upstream.port}
            if upstream.scheme == "socks5":
                entry["version"] = "5"
            outbounds.append(entry)
        outbounds.append({
            "type": "selector", "tag": GROUP, "default": route_tag(initial),
            "outbounds": [entry["tag"] for entry in outbounds],
            "interrupt_exist_connections": False,
        })
        return {
            "log": {"level": "error"},
            "inbounds": [{"type": "mixed", "listen": LOOPBACK, "listen_port": self.config.port}],
            "outbounds": outbounds,
            "route": {"final": GROUP},
            "experimental": {"clash_api": {
                "external_controller": f"{LOOPBACK}:{self.config.control_port}", "secret": self.secret,
            }},
        }

    def api(self, path, body=None):
        conn = http.client.HTTPConnection(LOOPBACK, self.config.control_port, timeout=3)
        try:
            conn.request(
                "GET" if body is None else "PUT", path,
                None if body is None else json.dumps(body),
                {"Authorization": f"Bearer {self.secret}", "Content-Type": "application/json"},
            )
            response = conn.getresponse()
            data = response.read()
            if response.status not in {200, 204}:
                raise RuntimeError(f"The controller returned HTTP {response.status}.")
            return json.loads(data) if data else None
        finally:
            conn.close()

    def selected(self):
        tag = self.api(f"/proxies/{GROUP}")["now"]
        return None if tag == WAITING else tag.removeprefix("upstream-")

    def connections(self):
        counts = {name: 0 for name in self.config.upstreams}
        for connection in self.api("/connections")["connections"] or []:
            for tag in set(connection["chains"]):
                name = tag.removeprefix("upstream-")
                if tag.startswith("upstream-") and name in counts:
                    counts[name] += 1
        return counts

    def switch(self, target):
        if target not in self.config.upstreams:
            return SwitchResult(False, f"Unknown upstream: {target}")
        previous = self.selected()
        before = probe(self.curl, self.config.upstreams[target], self.config.probe)
        if not before.ok:
            return SwitchResult(False, f"{target}: {before.stage}, {before.detail}. Current: {route_label(previous)}.")
        try:
            self.api(f"/proxies/{GROUP}", {"name": route_tag(target)})
            if self.selected() != target:
                raise RuntimeError("The controller did not confirm the new route.")
            after = probe(self.curl, self.config.endpoint, self.config.probe)
            if not after.ok:
                raise RuntimeError(f"{after.stage}: {after.detail}")
        except (*CONTROL_ERRORS, subprocess.TimeoutExpired) as error:
            try:
                self.api(f"/proxies/{GROUP}", {"name": route_tag(previous)})
                if self.selected() != previous:
                    raise RuntimeError("The controller reported an unexpected route.")
            except CONTROL_ERRORS as rollback_error:
                return SwitchResult(False, f"Could not confirm rollback to {route_label(previous)}. {rollback_error}")
            return SwitchResult(False, f"Rolled back to {route_label(previous)}. {error}")
        return SwitchResult(True, f"Selected {target}.")

    @contextmanager
    def run(self, initial):
        if initial is not None and initial not in self.config.upstreams:
            raise ValueError(f"Unknown upstream: {initial}")
        with tempfile.TemporaryDirectory(prefix="proxy-handoff-") as directory:
            path = Path(directory) / "sing-box.json"
            with path.open("x", encoding="utf-8") as file:
                json.dump(self.engine_config(initial), file)
            result = subprocess.run(
                [self.sing_box, "check", "-c", str(path)], capture_output=True,
                text=True, encoding="utf-8", errors="replace", timeout=10,
            )
            if result.returncode:
                raise RuntimeError(f"sing-box rejected the generated configuration. {result.stderr.strip()}")
            process = subprocess.Popen(
                [self.sing_box, "run", "-c", str(path)], stdin=subprocess.DEVNULL, cwd=directory,
            )
            try:
                for _ in range(40):
                    if process.poll() is not None:
                        raise RuntimeError("sing-box exited. Check whether the local ports are occupied.")
                    try:
                        if self.selected() == initial:
                            break
                    except CONTROL_ERRORS:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("The local sing-box controller did not become ready.")
                yield self
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def show_proxy_settings():
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        value = os.environ.get(key) or os.environ.get(key.lower())
        if value:
            try:
                endpoint = urlsplit(value if "://" in value else f"//{value}")
                summary = endpoint.hostname or "(set)"
                if endpoint.port:
                    summary += f":{endpoint.port}"
            except ValueError:
                summary = "(set)"
        else:
            summary = "(unset)"
        print(f"Environment {key}: {summary}")
    print(f"Environment NO_PROXY: {'(set)' if os.environ.get('NO_PROXY') or os.environ.get('no_proxy') else '(unset)'}")
    if os.name == "nt":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL"):
                try:
                    value, _ = winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    value = ""
                if name == "AutoConfigURL" or (isinstance(value, str) and (
                    "@" in value or not value.isprintable()
                )):
                    value = "(set)" if value else ""
                print(f"Windows {name}: {value or '(unset or off)'}")


def show_probe(name, result):
    print(f"{name}: [{result.stage}] {result.detail}")


def initial_route(relay, preferred):
    for name in dict.fromkeys([preferred, *relay.config.upstreams]):
        result = relay.switch(name)
        if result.applied:
            return name
        print(result.detail)
    return None


def serve(relay, preferred):
    shortcuts = {str(index): name for index, name in enumerate(relay.config.upstreams, start=1)}
    commands = "Commands: switch NAME, " + "/".join(shortcuts) + ", status, doctor, quit."
    with relay.run(None):
        selected = initial_route(relay, preferred)
        if selected is None:
            print(f"Listening at {relay.config.endpoint.url}. Start an upstream, then select it.")
        else:
            print(f"Ready at {relay.config.endpoint.url}. Selected {selected}.")
        print("Shortcuts: " + ", ".join(f"{key} = {name}" for key, name in shortcuts.items()))
        print(commands)
        while True:
            words = input("handoff> ").split()
            if words == ["quit"]:
                return
            try:
                if len(words) == 2 and words[0] == "switch":
                    print(relay.switch(words[1]).detail)
                elif len(words) == 1 and words[0] in shortcuts:
                    print(relay.switch(shortcuts[words[0]]).detail)
                elif words == ["status"]:
                    print(f"Selected: {route_label(relay.selected())}")
                    for name, count in relay.connections().items():
                        print(f"{name}: {count} open connection(s)")
                elif words == ["doctor"]:
                    show_probe(relay.config.endpoint.url, probe(relay.curl, relay.config.endpoint, relay.config.probe))
                    for name, upstream in relay.config.upstreams.items():
                        show_probe(name, probe(relay.curl, upstream, relay.config.probe))
                elif words:
                    print(commands)
            except (*CONTROL_ERRORS, subprocess.TimeoutExpired) as error:
                print(f"Command failed. Relay still running. {error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-c", "--config", type=Path, default=Path("proxy-handoff.toml"))
    parser.add_argument("--sing-box", default=os.environ.get("SING_BOX", "sing-box"))
    parser.add_argument("--curl", default=os.environ.get("CURL", "curl"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="show proxy settings and check each upstream")
    serve_parser = commands.add_parser("serve", help="run the interactive local relay")
    serve_parser.add_argument("--initial", help="preferred upstream at startup, if reachable")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        curl = shutil.which(args.curl)
        if not curl:
            raise RuntimeError("curl was not found. Add it to PATH or use --curl.")
        if args.command == "doctor":
            show_proxy_settings()
            results = []
            for name, upstream in config.upstreams.items():
                result = probe(curl, upstream, config.probe)
                show_probe(name, result)
                results.append(result.ok)
            return 0 if all(results) else 1
        sing_box = shutil.which(args.sing_box)
        if not sing_box:
            raise RuntimeError("sing-box was not found. Add it to PATH or use --sing-box.")
        initial = args.initial or next(iter(config.upstreams))
        if initial not in config.upstreams:
            raise ValueError(f"Unknown upstream: {initial}")
        serve(Relay(config, str(Path(sing_box).resolve()), str(Path(curl).resolve())), initial)
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.")
    except (OSError, TypeError, ValueError, AttributeError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"proxy-handoff: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
