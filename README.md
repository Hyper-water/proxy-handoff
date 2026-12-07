# Proxy Handoff

[中文快速上手](QUICKSTART.zh-CN.md)

Proxy Handoff gives your applications one stable loopback proxy address while you
switch between HTTP CONNECT and SOCKS5 upstreams. It checks the new upstream
before selecting it and verifies the fixed endpoint afterward. If that second
check fails, it restores the previous selection.

The relay uses [sing-box](https://sing-box.sagernet.org/). Established tunnels can
keep using the old upstream while it remains available. New tunnels use the
selected upstream, and an application's connection pool may still reuse an old
tunnel. If an upstream stops, any tunnels still using it will disconnect.

## Quick start on Windows

Requirements: [Python 3.11+](https://www.python.org/downloads/windows/),
`curl.exe`, and an official sing-box build with Clash API support. The project
has been tested with [sing-box 1.13.12](https://github.com/SagerNet/sing-box/releases/tag/v1.13.12).
Add the extracted sing-box folder to PATH or pass `--sing-box C:/path/sing-box.exe`
before the subcommand. The project does not install a network driver.

```powershell
git clone https://github.com/Hyper-water/proxy-handoff.git
cd proxy-handoff
Copy-Item proxy-handoff.example.toml proxy-handoff.toml
```

1. Edit `proxy-handoff.toml` and set each upstream URL to a proxy you control.
   An HTTP upstream must support CONNECT. Reserve distinct ports for the relay
   and controller. Start the configured proxies and keep them from automatically
   overwriting your system proxy while using the relay.
2. Run `python proxy_handoff.py doctor`. Then run
   `python proxy_handoff.py serve --initial primary` and keep the terminal open.
   The preferred upstream is tried first, followed by the other configured
   upstreams. If none passes, the relay still listens and waits for you to start
   and select an upstream. It blocks traffic while waiting. Wait for `Ready`
   or a successful switch before pointing an application at it.
3. Point the application at `http://127.0.0.1:17894`. If it uses the Windows
   system proxy, enter `127.0.0.1` and `17894` in Windows' manual proxy settings.
   Restart applications that read proxy settings only at startup.
4. At the relay prompt, type `switch backup` or `2` to select the second
   configured upstream, or `status` to view open
   connection counts reported by the relay. Before stopping the old route, let
   active work finish and check that its reported count is zero. Use
   `switch primary` or `1` to return.

Before typing `quit`, restore the application's previous proxy setting if it
still needs network access. Proxy Handoff does not change Windows settings.

### Diagnose a specific service

Set the probe URL and expected response codes to match the service. For example,
this checks a Codex HTTPS endpoint without sending an account token:

```toml
[probe]
url = "https://chatgpt.com/backend-api/codex/responses"
expected_status = [401, 405]
timeout_seconds = 8
```

`doctor` reports the calling process's proxy variables, the current user's
Windows manual proxy/PAC settings, and a result for each configured upstream.
It cannot inspect another process's inherited environment. Its exit code is 1
when any upstream fails. The interactive `doctor` command also checks the
fixed endpoint.

An expected HTTPS reply verifies reachability. It does not verify authentication,
WebSocket upgrades or recovery of an interrupted request. Switching is manual
in this version. The relay listens only on IPv4 loopback. The controller uses a
per-run token and also listens only on loopback. Configure unauthenticated
upstreams in this version.

## Tests

```powershell
python -m pip install -r requirements-test.txt
$env:SING_BOX = 'C:/path/sing-box.exe'
python -B -m unittest discover -s tests -v
```

The tests create their own local proxies and TLS certificate. They require
loopback networking and do not contact external proxy services or use accounts.

[MIT License](LICENSE)
