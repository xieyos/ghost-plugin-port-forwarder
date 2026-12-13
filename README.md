# Port Forwarder

<!-- Screenshot: the management page inside Ghost's plugin center (docs/screenshot.png, to be added). -->

## English

A Ghost Proxifier plugin (built on the [Ghost Proxifier plugin SDK](https://github.com/liliBestCoder/ghost-plugin-sdk)) that forwards local ports to remote hosts. Each rule is one listening port (TCP or UDP); its egress is **direct**, **Ghost's active upstream node**, or **a chosen Ghost node**. You manage it from Ghost's plugin center, or run it on its own without Ghost (direct only).

Inspired by [Jackarain/portmap](https://github.com/Jackarain/portmap) -- one TCP mapping and a config file; its own to-do list (SOCKS5, web management, statistics, many mappings) is what this plugin does, except that the proxy half is Ghost's: **there is no proxy protocol code in this plugin**. For a via-node rule Ghost connects through the node and hands the connected socket over (permission `upstream.connect`); the plugin only moves bytes, and the node's address and credentials never leave Ghost.

### Requirements

- Windows 10 1607 / Server 2016 or later, x64. No Visual C++ redistributable needed (static CRT).
- Hosted: Ghost Proxifier **1.2.1 or later** (`upstream.connect` first shipped there; an older Ghost refuses the package).
- Standalone: no Ghost needed.

### Install

- **Plugin center**: once listed, install it from the Store tab of Ghost's plugins page and confirm the two permissions when enabling it: `upstream.connect` (open connections through your nodes) and `log.write` (write to Ghost's application log).
- **Developer mode, local install**: turn on plugin developer mode in Ghost's settings, then use local install on the plugins page and pick `com.qtvz.xieyos.port-forwarder-<version>.gpkg` from a release. A local install skips the registry's signature checks -- only install packages you trust.

### Rules

| Field | Meaning |
|---|---|
| Name | 1-64 characters |
| Protocol | TCP or UDP |
| Listen | `127.0.0.1` (default: this machine only), `0.0.0.0` or one of this machine's IPv4 addresses; port 1-65535 |
| Remote | IPv4, IPv6 (no brackets) or a host name; port 1-65535 |
| Egress | Direct / follow Ghost's active node / a chosen node |
| Limits | Max connections per rule (default 128, 1-1024); UDP idle timeout in seconds (default 60, 5-3600) |

At most 64 rules; two enabled rules cannot share a (protocol, address, port), `0.0.0.0` conflicts with any address on the same port, and a rule that forwards to its own listener is refused. Each rule shows its status, active/total connections, bytes up/down and its last error.

### Egress and UDP

- **Direct**: the plugin resolves the remote host and connects itself.
- **Through a node**: Ghost connects through the node and hands the connection over. **Fail closed**: when the node is unreachable or Ghost refuses or is unavailable, the client connection is closed -- **never retried directly**, which would quietly send the traffic from your real address.
- **UDP through a node** needs a SOCKS5 node whose **UDP relay is enabled and verified in Ghost** (the UDP switch on the upstream page). If the node cannot relay, the rule's datagrams are dropped and counted.
- Some nodes cannot relay UDP to a **host name**: if a UDP rule gets nothing back, try an IP address as the remote.
- Hosted without `upstream.connect`, with Ghost unavailable, or standalone, a via-node rule **does not listen**; its status is `permission_missing`, `ghost_unavailable` or `needs_ghost`.

### LAN exposure

Listening on `0.0.0.0` or a LAN address lets **anyone on the network** reach the remote through that port -- for a via-node rule, that lends them your upstream node. A non-loopback address therefore cannot be saved without ticking the acknowledgement in the form.

Windows Firewall asks the first time the plugin listens: **allow private networks only**. Every upgrade changes the install path (`plugins\<id>\<version>\`), so the firewall asks again.

### SSH tunnels

Besides the rules, the plugin can keep SSH connections open and forward ports over them, like `ssh -L` and `ssh -R`. They are on the **Tunnels** tab, in the management page and in the standalone window:

- **Local (`-L`)**: this machine listens; each connection is opened by the SSH server to the target, whose name the server resolves. The listener stays bound while the tunnel reconnects; a client that connects meanwhile is closed at once. A local forward and a TCP rule cannot share a listen port.
- **Remote (`-R`)**: the SSH server listens; each connection is opened by the plugin to a target on this machine or its network. The target must be a **loopback or private IP address**, not a name: anything else would turn the plugin into a proxy from the server's side.
- The connection to the SSH server takes the same egress as a rule: direct, the active node, or a chosen node -- and through a node it is never retried directly. Hosted, a **direct** tunnel needs Ghost's `ghost.egress` permission; without it the tunnel shows `permission_missing`.
- A dropped connection is retried after 1, 2, 4 ... up to 60 seconds. A refused login, a missing secret or an unconfirmed host key is not retried until you change that tunnel, save it again, or confirm the key.
- **Host keys**: the first connection stops and shows the server's SHA-256 fingerprint on the tunnel; compare it with the one the server's administrator gives you and confirm it. No credential is sent before that. If the key later changes, the tunnel stops again: the saved fingerprint can only be removed (and the new one then confirmed), never ignored.
- **Credentials** (a password, or a private key with an optional passphrase) are encrypted with Windows DPAPI for the current user, one file each under `secrets\`, and never shown again: when you edit a tunnel, an empty field keeps the stored one. A private key is pasted or read from a file you choose. `~/.ssh` and ssh-agent are not read.

Tunnels live in `tunnels.json` in the data directory, next to `rules.json` and under the same rules: a damaged file is renamed aside, never repaired (while such a copy is there, the credentials it refers to are kept too). Confirmed host keys are in `known_hosts.json`. The same through the page's API (JSON, under the management page's own address, with its checks):

| Request | Effect |
|---|---|
| `GET api/state` | `ssh`: the tunnels with their status, forwards and counters; secrets only as "set" |
| `POST api/ssh` | a new tunnel: `name`, `server {host, port}`, `user`, `auth {kind: "password"\|"key", secret, passphrase}`, `egress`, `forwards` |
| `POST api/ssh/<id>` | the whole tunnel, replaced; without `auth.secret` the stored one is kept |
| `POST api/ssh/<id>/enable`, `/disable`, `/delete` | |
| `POST api/ssh/<id>/hostkey/confirm` | `{"fingerprint": "SHA256:..."}`, exactly the one the server is showing |
| `POST api/ssh/<id>/hostkey/forget` | forgets the server's key; its tunnels ask again |

A forward is `{"dir": "local", "listen": {addr, port}, "target": {host, port}}` or `{"dir": "remote", "bind": {addr, port}, "target": {host, port}}`.

### FRP tunnels

The plugin can run [frp](https://github.com/fatedier/frp)'s client for you: one `frpc.exe` per server (frps), started, watched and stopped with the plugin. They are on the **Tunnels** tab too.

- **You bring `frpc.exe`**, version 0.72.0 or later, and give its full path on a local drive. The plugin does not contain it and never downloads it.
- **Proxies** open a service of this machine or its network on the server: `tcp`, `udp`, `http`, `https`, `stcp`, `xtcp`. The local target must be a **loopback or private IP address**, as for `-R`.
- **Visitors** (`stcp`, `xtcp`) listen here and reach a proxy someone else registered under that name and secret. Their port cannot also be a TCP rule's or a `-L` forward's.
- The connection to the server takes the same egress as a rule: direct, the active node, or a chosen node -- and through a node it is never retried directly. frpc itself only ever sees a loopback port of the plugin, which no other program can use. Hosted, a **direct** tunnel needs Ghost's `ghost.egress` permission.
- `xtcp` is a direct connection between the two sides. It needs egress `direct` (`xtcp_needs_direct` otherwise), and frpc then asks its default public STUN server for this machine's address.
- Adding or changing a proxy or visitor is handed to the running frpc; the others keep their connections. Anything else starts it anew.
- A dropped connection is retried, by frpc or by the plugin after 1, 2, 4 ... up to 60 seconds. A refused token (`frp_login_failed`), a missing or too old `frpc.exe` (`frpc_missing`, `frpc_too_old`) or a missing secret is not retried until you save that tunnel again.
- **Secrets** (the token, an `stcp` / `xtcp` key) are kept like the SSH ones and handed to frpc in its environment, never in a file. Like any process's environment, programs running as the same user can read it.
- `tls` (on by default) encrypts the connection to the server; frpc does **not** check who the server is.

They live in the same `tunnels.json`; frpc's own configuration and log are under `frp\<id>\` in the data directory.

| Request | Effect |
|---|---|
| `GET api/state` | `frp`: the tunnels with their status, each proxy and visitor, and counters; secrets only as "set" |
| `POST api/frp` | a new tunnel: `name`, `frpcPath`, `server {host, port}`, `token`, `tls`, `egress`, `proxies`, `visitors` |
| `POST api/frp/<id>` | the whole tunnel, replaced; a `token` or `secret` left out keeps the stored one, `"token": ""` clears it |
| `POST api/frp/<id>/enable`, `/disable`, `/delete` | |

A proxy is `{"name", "type", "local": {host, port}}` with `"remotePort"` (`tcp`, `udp`), `"customDomains": [...]` and/or `"subdomain"` (`http`, `https`), or `"secret"` (`stcp`, `xtcp`). A visitor is `{"name", "type", "serverName", "secret", "listen": {addr, port}}`; a listen address other than 127.0.0.1 also needs `"lanAck": true`.

### Standalone

Run `port-forwarder.exe` without Ghost (every [Release](https://github.com/xieyos/ghost-plugin-port-forwarder/releases/latest) carries it: one file, no installer, byte for byte the one inside the plugin package):

- By default it opens a **native window** ([Slint](https://slint.dev/)): the rules and tunnels with their status and counters; add, edit, enable, disable and delete -- the same as the management page in the plugin center; Help > About. **Closing the window stops all forwarding** (so does File > Exit).
- `--web`: no window; the management page opens in the default browser instead (its address is also printed on the console). Ctrl+C or the page's Stop button ends it.
- `--no-browser`: no window and no browser; only the management page (its address printed on the console), for unattended use. Ctrl+C or the page's Stop button ends it.
- Direct rules and tunnels only; those through a node show `needs_ghost` and do not run.
- Data directory `%LOCALAPPDATA%\com.qtvz.xieyos.port-forwarder\` (rules in `rules.json`, tunnels in `tunnels.json`, log in `port-forwarder.log`, rolled at 1 MB x 2); `--data-dir <dir>` uses another one.
- One instance per data directory.

### Security

- The management page listens on `127.0.0.1` only, under a random 128-bit path prefix made at every start; it checks `Host`, requires a same-origin `Origin` and `Content-Type: application/json` on writes, and its CSP lets only Ghost's page frame it (nobody, standalone).
- The log never records client addresses, per-connection destinations, or the page's address.
- A damaged rules file is kept under a new name (`rules.json.corrupt-<time>`); the plugin starts with no rules and the page says so.

### Building from source

Visual Studio 2022 ("Desktop development with C++"), CMake 3.21 or later, and [Rust](https://rustup.rs/) 1.92 or later (`x86_64-pc-windows-msvc`; CI pins it as `RUSTUP_TOOLCHAIN` in `.github/workflows/ci.yml`). Slint 1.18.1, the standalone window's toolkit, is fetched from GitHub at configure time (pinned to its commit) and compiled with its Rust dependencies (from Slint's own `Cargo.lock`) into the exe, statically -- the first build needs the network and takes a few minutes longer:

```bash
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The result is `build/Release/port-forwarder.exe`. The version has one source: `version` in `manifest.json`. The packing check (`test_pack`) needs Python 3.9+ and a checkout of [ghost-plugin-sdk](https://github.com/liliBestCoder/ghost-plugin-sdk) (by default `../ghost-plugin-sdk` next to this repository, or set `GHOST_PLUGIN_SDK` / `-DPF_GHOST_SDK_DIR=`); without them it shows as Skipped. When the checkout is a git repository, its HEAD must be the `SDK_REF` pinned in `.github/workflows/ci.yml`, or the check fails. `test_page` drives the management page in headless Microsoft Edge and `test_window` the standalone window through UI Automation (PowerShell 7, a desktop at least 1300 pixels high); without what they need they show as Skipped.

### Releasing (maintainer)

Push a `v<version>` tag: `.github/workflows/release.yml` builds, tests, packs and signs with the SDK's `gpkg.py`, and creates the GitHub Release with three assets (`ghost-plugin.json`, `ghost-plugin.json.sig`, the `.gpkg`). One-time setup:

1. `python <sdk>/tools/plugin/gpkg.py keygen --out <a directory outside the repository>`;
2. commit `dev-public.b64` at the repository root (the workflow verifies the signature with it, and checks before building that it exists and holds a 64-byte public key);
3. store the whole of `dev-private.pem` as the repository secret `GHOST_DEV_KEY_PEM`, and keep the local copy offline.

The private key never goes into the repository (`.gitignore` blocks `*.pem`, `*.key`, `.keys/`).

### License

MIT, see [LICENSE](LICENSE). Third party, see [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt): nlohmann/json (MIT); [Slint](https://slint.dev/), the standalone window's toolkit, used under the **Slint Royalty-free Desktop, Mobile, and Web Applications License 2.0** -- which requires the `AboutSlint` widget in an About dialog reachable from the application's top-level menu (here: Help > About); keep it when changing the window. The licences of Slint's Rust dependencies are in the same file.

---

## 中文

一个 Ghost Proxifier 插件（基于 [Ghost Proxifier 插件 SDK](https://github.com/liliBestCoder/ghost-plugin-sdk)）：把本机端口转发到远端地址。每条规则一个监听端口（TCP 或 UDP），出口可以是**直连**、**Ghost 当前激活的上游节点**，或**指定的某个 Ghost 节点**。在 Ghost 的插件中心里管理，也能脱离 Ghost 独立运行（仅直连）。

灵感来自 [Jackarain/portmap](https://github.com/Jackarain/portmap)——一条 TCP 映射加一份配置文件；它自己的待办（SOCKS5、Web 管理、统计、多条映射）正是这里做的事，只不过代理这一半交给了 Ghost：**本插件里没有任何代理协议代码**。经节点的连接由 Ghost 建好、把连好的 socket 交给本插件（权限 `upstream.connect`），本插件只搬字节，节点的地址与凭据从不离开 Ghost。

### 要求

- Windows 10 1607 / Server 2016 或更新，x64。不需要 VC++ 运行库（静态链接）。
- 托管运行：Ghost Proxifier **≥ 1.2.1**（`upstream.connect` 从这一版开始；更旧的 Ghost 会整包拒绝本插件）。
- 独立运行：不需要 Ghost。

### 安装

- **插件中心**：上架之后，在 Ghost 的插件页「商店」里安装，启用时确认两项权限：`upstream.connect`（经你的节点开连接）与 `log.write`（写 Ghost 的应用日志）。
- **开发者模式本地安装**：在 Ghost 设置里打开插件开发者模式，然后在插件页用本地安装，选 Release 里的 `com.qtvz.xieyos.port-forwarder-<版本>.gpkg`。本地安装的插件不经注册表签名校验，只装你信任的包。

### 规则

| 字段 | 说明 |
|---|---|
| 名称 | 1–64 个字符 |
| 协议 | TCP 或 UDP |
| 监听 | `127.0.0.1`（默认，只有本机能连）、`0.0.0.0` 或本机某个 IPv4 地址；端口 1–65535 |
| 远端 | IPv4、IPv6（不带方括号）或主机名；端口 1–65535 |
| 出口 | 直连 / 跟随 Ghost 激活节点 / 指定节点 |
| 上限 | 每规则最大连接数（默认 128，1–1024）；UDP 空闲回收秒数（默认 60，5–3600） |

至多 64 条规则；启用的规则不能占同一个（协议, 地址, 端口），`0.0.0.0` 与同端口的任何地址冲突；转发到自己的监听地址会被拒绝。每条规则显示状态、活动/累计连接、上下行字节与最近一次错误。

### 出口与 UDP

- **直连**：本插件自己解析远端地址并连接。
- **经节点**：Ghost 经该节点建连接后交给本插件。**失败即关闭**：节点连不上、Ghost 拒绝或不可用时，客户端连接被关掉，**绝不回落直连**——否则流量会悄悄用你的真实地址出去。
- **UDP 经节点**要求该节点是 SOCKS5，且在 Ghost 里**已开启并验证 UDP 中继**（上游页的 UDP 开关）。节点不能中继 UDP 时，这条规则的数据报被丢弃并计数。
- 有些节点不能把 UDP 发往**主机名**：UDP 规则不通时，把远端换成 IP 地址试试。
- 托管但未授予 `upstream.connect`、Ghost 不可用、或独立运行时，经节点的规则**不监听**，状态分别是 `permission_missing` / `ghost_unavailable` / `needs_ghost`。

### 局域网暴露

监听 `0.0.0.0` 或局域网地址时，**局域网里任何人**都能经这个端口访问远端——经节点的规则等于把你的上游节点借给了他们。所以非回环地址必须在表单里勾选确认才能保存。

Windows 防火墙会在第一次监听时弹框：**只允许「专用网络」**。插件每次升级，安装路径（`plugins\<id>\<版本>\`）都会变，防火墙会再问一次。

### SSH 隧道

除了规则，插件还能保持 SSH 连接并在其上转发端口，相当于 `ssh -L` 与 `ssh -R`。在管理页和独立窗口的「**隧道**」页签里管理：

- **本地转发（`-L`）**：本机监听，每条连接由 SSH 服务器去连目标，目标主机名也由服务器解析。隧道重连期间监听不释放，这时连进来的客户端会被立即关掉。本地转发与 TCP 规则不能占同一个监听端口。
- **远程转发（`-R`）**：SSH 服务器监听，每条连接由插件去连本机或局域网里的目标。目标必须是**回环或私网 IP 地址**，不能是主机名：否则插件就成了服务器那一侧的代理。
- 连 SSH 服务器的出口与规则相同：直连、激活节点或指定节点；经节点失败时绝不回落直连。托管运行时，**直连**的隧道需要 Ghost 的 `ghost.egress` 权限，没有则显示 `permission_missing`。
- 断线后按 1、2、4……最多 60 秒的间隔重试。登录被拒、机密缺失或主机指纹未确认时不重试，直到你修改或重新保存这条隧道，或确认指纹。
- **主机指纹**：第一次连接会停下，在隧道上给出服务器的 SHA-256 指纹；请与服务器管理员给的核对，一致再确认，确认之前不发送任何凭据。之后指纹变了，隧道会再次停下——只能删除已保存的指纹再重新确认，不能忽略。
- **凭据**（密码，或私钥加可选口令）用 Windows DPAPI 按当前用户加密，每项一个文件，存在 `secrets\` 下，之后不再显示；编辑隧道时留空就是不改。私钥可以粘贴，也可以从你选的文件读入。插件不读 `~/.ssh`，也不连 ssh-agent。

隧道存在数据目录的 `tunnels.json`，与 `rules.json` 并列、规矩相同：文件损坏时改名保留，从不修补（改名的副本还在时，它引用的凭据也会保留）。已确认的指纹在 `known_hosts.json`。也可以走管理页的 API（JSON，走管理页自己的地址与校验）：

| 请求 | 作用 |
|---|---|
| `GET api/state` | `ssh`：隧道及其状态、转发与计数；机密只显示「已设置」 |
| `POST api/ssh` | 新建隧道：`name`、`server {host, port}`、`user`、`auth {kind: "password"\|"key", secret, passphrase}`、`egress`、`forwards` |
| `POST api/ssh/<id>` | 整条替换；不带 `auth.secret` 时沿用已存的 |
| `POST api/ssh/<id>/enable`、`/disable`、`/delete` | |
| `POST api/ssh/<id>/hostkey/confirm` | `{"fingerprint": "SHA256:..."}`，必须正是服务器此刻给出的那个 |
| `POST api/ssh/<id>/hostkey/forget` | 删除该服务器的指纹，连它的隧道会重新询问 |

一条转发写作 `{"dir": "local", "listen": {addr, port}, "target": {host, port}}` 或 `{"dir": "remote", "bind": {addr, port}, "target": {host, port}}`。

### FRP 隧道

插件可以替你运行 [frp](https://github.com/fatedier/frp) 的客户端：每台服务器（frps）一个 `frpc.exe`，由插件启动、看护和停止。同样在「**隧道**」页签里管理。

- **`frpc.exe` 由你自备**，版本 0.72.0 或更高，填它在本地磁盘上的完整路径。插件不附带，也不会下载它。
- **代理**把本机或局域网里的服务开到服务器上：`tcp`、`udp`、`http`、`https`、`stcp`、`xtcp`。本地目标必须是**回环或私网 IP 地址**，与 `-R` 相同。
- **访问者**（`stcp`、`xtcp`）在本机监听，连到别人用同一个名字和密钥登记的代理。它的端口不能与 TCP 规则或 `-L` 转发重复。
- 连服务器的出口与规则相同：直连、激活节点或指定节点；经节点失败时绝不回落直连。frpc 自己只看得到插件开的一个回环端口，其他进程用不了这个端口。托管运行时，**直连**的隧道需要 Ghost 的 `ghost.egress` 权限。
- `xtcp` 是两端之间的直接连接，只能用于直连出口（否则 `xtcp_needs_direct`），并且 frpc 会向它默认的公共 STUN 服务器查询本机地址。
- 增改代理或访问者会交给正在运行的 frpc，其余代理的连接不受影响；改别的则重新启动它。
- 断线由 frpc 自己重连，或由插件按 1、2、4……最多 60 秒的间隔重启。令牌被拒（`frp_login_failed`）、`frpc.exe` 找不到或太旧（`frpc_missing`、`frpc_too_old`）、机密缺失时不重试，直到你重新保存这条隧道。
- **机密**（令牌、`stcp` / `xtcp` 的密钥）的存法与 SSH 的相同，经环境变量交给 frpc，从不写进文件。与任何进程的环境变量一样，同一用户运行的程序读得到它。
- `tls`（默认开启）加密到服务器的连接；frpc **不**核对服务器的身份。

它们存在同一个 `tunnels.json`；frpc 自己的配置和日志在数据目录的 `frp\<id>\` 下。

| 请求 | 作用 |
|---|---|
| `GET api/state` | `frp`：隧道及其状态、每个代理与访问者、计数；机密只显示「已设置」 |
| `POST api/frp` | 新建隧道：`name`、`frpcPath`、`server {host, port}`、`token`、`tls`、`egress`、`proxies`、`visitors` |
| `POST api/frp/<id>` | 整条替换；不带 `token` 或 `secret` 时沿用已存的，`"token": ""` 清除它 |
| `POST api/frp/<id>/enable`、`/disable`、`/delete` | |

一个代理写作 `{"name", "type", "local": {host, port}}`，另加 `"remotePort"`（`tcp`、`udp`）、`"customDomains": [...]` 与/或 `"subdomain"`（`http`、`https`），或 `"secret"`（`stcp`、`xtcp`）。一个访问者写作 `{"name", "type", "serverName", "secret", "listen": {addr, port}}`；监听地址不是 127.0.0.1 时还要 `"lanAck": true`。

### 独立运行

不经 Ghost 直接运行 `port-forwarder.exe`（每个 [Release](https://github.com/xieyos/ghost-plugin-port-forwarder/releases/latest) 都附带这个文件，单文件、免安装，与插件包里的那个逐字节相同）：

- 默认打开一个**原生窗口**（[Slint](https://slint.dev/)）：规则与隧道的列表、状态与计数、新增/编辑/启用/停用/删除，和插件中心里的管理页一样；「帮助 → 关于」。**关闭窗口即停止所有转发**（「文件 → 退出」同理）。
- `--web`：不开窗口，改为在默认浏览器里打开管理页（地址也打印在控制台），Ctrl+C 或页面上的「停止」退出。
- `--no-browser`：不开窗口也不开浏览器，只起管理页（地址打印在控制台），适合无人值守；Ctrl+C 或页面上的「停止」退出。
- 只支持直连的规则和隧道；经节点的显示 `needs_ghost`，不运行。
- 数据目录 `%LOCALAPPDATA%\com.qtvz.xieyos.port-forwarder\`（规则 `rules.json`、隧道 `tunnels.json`、日志 `port-forwarder.log`，滚动 1 MB × 2）；`--data-dir <目录>` 换数据目录。
- 同一数据目录只能有一个实例。

### 安全

- 管理页只监听 `127.0.0.1`，地址带一个每次启动随机生成的 128 位路径前缀；校验 `Host`，写操作要求同源 `Origin` 与 `Content-Type: application/json`；CSP 只允许 Ghost 的页面嵌入它（独立运行时谁都不能嵌入）。
- 日志从不记录客户端地址与逐连接的目的地，也从不记录页面地址。
- 规则文件损坏时改名保留（`rules.json.corrupt-<时间>`），以空表启动，页面提示。

### 从源码构建

需要 Visual Studio 2022（「使用 C++ 的桌面开发」）、CMake ≥ 3.21，以及 [Rust](https://rustup.rs/) ≥ 1.92（`x86_64-pc-windows-msvc`；CI 钉在 `.github/workflows/ci.yml` 的 `RUSTUP_TOOLCHAIN`）。独立运行的窗口用的 Slint 1.18.1 在配置时从 GitHub 取源码（钉到提交），构建时连同它的 Rust 依赖（按 Slint 自带的 `Cargo.lock`）一起编译、静态链接进 exe——第一次构建要联网，也要多花几分钟：

```bash
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

产物 `build/Release/port-forwarder.exe`。版本号只有一个来源：`manifest.json` 的 `version`。打包检查（`test_pack`）需要 Python ≥ 3.9 与一份 [ghost-plugin-sdk](https://github.com/liliBestCoder/ghost-plugin-sdk) 检出（默认在本仓库旁边的 `../ghost-plugin-sdk`，或设环境变量 `GHOST_PLUGIN_SDK` / `-DPF_GHOST_SDK_DIR=`）；缺了就显示 Skipped。检出是 git 仓库时，它的 HEAD 必须是 `.github/workflows/ci.yml` 里钉住的 `SDK_REF`，否则检查失败。 `test_page` 用无界面的 Microsoft Edge 操作管理页，`test_window` 经 UI 自动化操作独立窗口（需要 PowerShell 7 和至少 1300 像素高的桌面）；条件不满足时显示为 Skipped。

### 发版（维护者）

推一个 `v<版本>` 标签，`.github/workflows/release.yml` 构建、测试、用 SDK 的 `gpkg.py` 打包与签名，并建 GitHub Release（三个资产：`ghost-plugin.json`、`ghost-plugin.json.sig`、`.gpkg`）。一次性准备：

1. `python <sdk>/tools/plugin/gpkg.py keygen --out <仓库之外的目录>`；
2. 把 `dev-public.b64` 提交到仓库根（工作流用它复核签名；构建开始前先检查它存在且是 64 字节的公钥，缺了直接失败）；
3. 把 `dev-private.pem` 的全部内容存成仓库 secret `GHOST_DEV_KEY_PEM`，本地那份离线保管。

私钥永远不进仓库（`.gitignore` 挡着 `*.pem`、`*.key`、`.keys/`）。

### 许可

MIT，见 [LICENSE](LICENSE)。第三方见 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)：nlohmann/json（MIT）；独立运行窗口用的 [Slint](https://slint.dev/) 按 **Slint Royalty-free Desktop, Mobile, and Web Applications License 2.0** 使用——它要求在应用顶层菜单可达的「关于」对话框里显示 `AboutSlint` 控件（本程序：「帮助 → 关于」），改界面时不要去掉；Slint 的 Rust 依赖各自的许可也在该文件里。

---

