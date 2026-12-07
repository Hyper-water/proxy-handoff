# Windows 快速上手

Proxy Handoff 给应用提供固定的本地代理地址。切换时，它先测试目标代理，再把新连接交给目标代理。旧代理仍在线时，已经建立的连接可以继续使用它。

## 1. 准备

安装 [Python 3.11 或更新版本](https://www.python.org/downloads/windows/)，准备支持 Clash API 的 [sing-box](https://github.com/SagerNet/sing-box/releases/tag/v1.13.12) 和 `curl.exe`。建议把 sing-box 所在目录加到 PATH。Windows 上可用 `Get-Command curl.exe` 检查 curl。

在 PowerShell 运行以下命令，或从 GitHub 下载仓库 ZIP 并在解压目录打开 PowerShell。

```powershell
git clone https://github.com/Hyper-water/proxy-handoff.git
cd proxy-handoff
Copy-Item proxy-handoff.example.toml proxy-handoff.toml
```

## 2. 配置并启动

编辑 `proxy-handoff.toml`，把示例端口改成两款软件实际监听的端口。为转发入口和控制端口预留两个独立端口。下面的 `primary` 和 `backup` 是自定义名称。HTTP 代理需要支持 CONNECT，SOCKS5 可以写成 `socks5://127.0.0.1:10808`。

```toml
[upstreams.primary]
url = "http://127.0.0.1:7890"

[upstreams.backup]
url = "socks5://127.0.0.1:10808"
```

让两款代理软件同时运行在各自端口。使用固定入口期间，将软件的系统代理模式设成不改变系统代理，避免其中一个覆盖你的设置。然后运行：

```powershell
python proxy_handoff.py doctor
python proxy_handoff.py serve --initial primary
```

如果 sing-box 不在 PATH 中，用 `python proxy_handoff.py --sing-box "C:/工具/sing-box.exe" serve --initial primary`。启动后保持窗口打开。`--initial primary` 指定首选线路。首选线路不可用时，工具会尝试其他已配置的线路。若都不可用，窗口会显示 `Listening`，入口保持监听并阻断流量。此时启动一个代理，再在窗口里选择它即可。

## 3. 让应用只连一个端口

等工具显示 `Ready` 或切换成功后，再在应用里配置 HTTP 代理 `127.0.0.1:17894`。对于读取 Windows 系统代理的应用，在 **设置 → 网络和 Internet → 代理 → 手动设置代理** 填地址 `127.0.0.1`、端口 `17894`。如果应用只在启动时读取代理设置，需要在首次配置后彻底退出并重新打开一次。

在代理工具窗口输入 `switch backup` 或 `2` 切到第二条线路，输入 `switch primary` 或 `1` 切回第一条。数字按配置文件顺序对应各线路，窗口启动时会列出对应关系。用 `status` 查看转发器报告的连接数。等正在进行的任务完成，并确认旧代理的报告数为零，再退出旧代理软件。退出工具前，如果应用还需要上网，请先把代理设置改回原来的值。

## 针对 Codex 排查

将示例配置中的 `[probe]` 替换为以下内容，然后运行 `doctor`。探测请求不带登录信息。

```toml
[probe]
url = "https://chatgpt.com/backend-api/codex/responses"
expected_status = [401, 405]
timeout_seconds = 8
```

- `tcp` 表示连不上代理端口，先确认软件正在监听。
- `proxy` 表示代理拒绝握手或隧道，检查协议和软件设置。
- `tls`、`https-timeout` 或 `http-status` 表示还需检查目标站点、代理规则或证书。

HTTPS 探测通过只说明能到达该端点。登录、长连接和服务端状态还需要在实际应用中验证。
