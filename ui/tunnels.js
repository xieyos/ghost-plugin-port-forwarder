// The Tunnels tab: SSH and FRP tunnels, their editors, and the question about a server's
// fingerprint. A client of api/ssh, api/frp and api/state (ssh_api.h, frp_api.h). The rules at
// the top of app.js hold here too, and one more:
//
//   * A secret goes one way. The plugin never sends one, only "set"; a secret's field is empty
//     when its form opens and is emptied when the form closes, whatever the outcome.
"use strict";

(function () {
  var app = window.pfApp;
  var t = app.t, $ = app.$, el = app.el, codeText = app.codeText;

  app.addStrings({
    add_ssh: ["新增 SSH 隧道", "Add SSH tunnel"],
    add_frp: ["新增 FRP 隧道", "Add FRP tunnel"],
    new_ssh: ["新增 SSH 隧道", "New SSH tunnel"],
    edit_ssh: ["编辑 SSH 隧道", "Edit SSH tunnel"],
    new_frp: ["新增 FRP 隧道", "New FRP tunnel"],
    edit_frp: ["编辑 FRP 隧道", "Edit FRP tunnel"],
    no_tunnels: ["还没有隧道。", "No tunnels yet."],
    delete_tunnel_confirm: ["确定删除这条隧道？", "Delete this tunnel?"],
    tf_server: ["服务器", "Server"],
    tf_server_port: ["服务器端口", "Server port"],
    tf_user: ["用户名", "User name"],
    tf_auth: ["登录方式", "Sign in with"],
    auth_password: ["密码", "Password"],
    auth_key: ["私钥", "Private key"],
    tf_password: ["密码", "Password"],
    tf_key: ["私钥（OpenSSH 或 PEM 文本）", "Private key (OpenSSH or PEM text)"],
    tf_key_file: ["从文件读取私钥", "Read the key from a file"],
    tf_passphrase: ["私钥口令（没有就留空）", "Key passphrase (leave empty if none)"],
    tf_token: ["令牌（服务器不要求就留空）", "Token (leave empty if the server asks for none)"],
    tf_clear_token: ["删除已保存的令牌", "Remove the saved token"],
    tf_tls: ["用 TLS 加密到服务器的连接", "Encrypt the connection to the server with TLS"],
    tf_frpc: ["frpc.exe 的完整路径（0.72.0 或更高）", "Full path of frpc.exe (0.72.0 or later)"],
    frpc_hint: [
      "插件不附带也不下载 frpc.exe，请自行从 frp 项目获取。",
      "The plugin neither contains nor downloads frpc.exe; get it from the frp project."
    ],
    secret_kept: ["已设置，留空则不改", "Set; leave empty to keep it"],
    h_forwards: ["端口转发", "Forwards"],
    h_proxies: ["代理（把本机的服务开到服务器上）", "Proxies (open a local service on the server)"],
    h_visitors: ["访问者（在本机连接别人的 stcp / xtcp 代理）", "Visitors (reach someone's stcp / xtcp proxy from here)"],
    add_forward: ["添加转发", "Add forward"],
    add_proxy: ["添加代理", "Add proxy"],
    add_visitor: ["添加访问者", "Add visitor"],
    remove: ["移除", "Remove"],
    f_dir: ["方向", "Direction"],
    dir_local: ["本机监听 → 服务器去连（-L）", "Listen here → server connects (-L)"],
    dir_remote: ["服务器监听 → 本机去连（-R）", "Server listens → connect from here (-R)"],
    f_bind_addr: ["服务器上的监听地址", "Address to listen on at the server"],
    f_bind_port: ["服务器上的监听端口", "Port to listen on at the server"],
    f_target_host: ["目标主机", "Target host"],
    f_target_ip: ["目标 IP（本机或局域网）", "Target IP (this computer or the local network)"],
    f_target_port: ["目标端口", "Target port"],
    f_type: ["类型", "Type"],
    f_local_ip: ["本地 IP（本机或局域网）", "Local IP (this computer or the local network)"],
    f_local_port: ["本地端口", "Local port"],
    f_remote_port_frp: ["服务器上的端口", "Port on the server"],
    f_domains: ["自定义域名（多个用逗号分隔）", "Custom domains (separate several with commas)"],
    f_subdomain: ["子域名", "Subdomain"],
    f_secret: ["密钥", "Secret key"],
    f_server_name: ["要连接的代理名称", "Name of the proxy to reach"],
    lan_warning_tunnel: [
      "监听在非回环地址上：局域网内任何人都能使用这个端口。Windows 防火墙可能会弹出提示，请只允许专用网络。",
      "This listens beyond this computer: anyone on your local network can use this port. Windows Firewall may ask about it; allow private networks only."
    ],
    eg_hint_permission: [
      "Ghost 还没有授予本插件直接联网的权限（ghost.egress）：直连的隧道不会运行。",
      "Ghost has not granted this plugin direct network access (ghost.egress): a direct tunnel will not run."
    ],
    hk_new: [
      "第一次连接 {s}。请与服务器管理员给的指纹核对，一致再确认；确认之前不会发送密码或密钥。",
      "First connection to {s}. Compare this fingerprint with the one its administrator gives you, and confirm only if they match. No password or key is sent before that."
    ],
    hk_changed: [
      "{s} 的指纹与你确认过的不同：服务器可能重装过，也可能有人在冒充它。查明原因后，可以删除已保存的指纹，再重新核对。",
      "{s} shows another fingerprint than the one you confirmed: it may have been reinstalled, or someone may be posing as it. Once you know why, remove the saved fingerprint and check the new one."
    ],
    hk_confirm: ["指纹一致，确认", "They match, confirm"],
    hk_forget: ["删除已保存的指纹", "Remove the saved fingerprint"],
    retry_in: ["{n} 秒后重试", "next try in {n} s"],
    conns_total: ["累计 {t} 个连接", "{t} connections so far"],
    bt_corrupt: [
      "隧道文件无效（{c}），已另存为 {f}，本次以空列表启动。",
      "The tunnels file was invalid ({c}); it was kept as {f} and the plugin started with no tunnels."
    ],
    bt_corrupt_kept: [
      "隧道文件无效（{c}），且未能另存；在问题解决前不会保存对隧道的更改。",
      "The tunnels file is invalid ({c}) and could not be moved aside; changes to tunnels will not be saved until that is fixed."
    ],
    bt_locked: [
      "隧道文件未能读取（{c}）；在能读取之前不会保存对隧道的更改。",
      "The tunnels file could not be read ({c}); changes to tunnels will not be saved until it can."
    ]
  });

  var FRP_TYPES = ["tcp", "udp", "http", "https", "stcp", "xtcp"];
  var cards = {};          // tunnel id -> { root, parts, ... }
  var pendingDelete = {};  // tunnel id -> true while its question shows
  var editing = null;      // null, or { kind: "ssh" | "frp", id: "" for a new one }
  var rows = { forwards: [], proxies: [], visitors: [] };  // the open editor's list rows

  // ---- What a tunnel shows -----------------------------------------------------------------
  function lists() {
    var s = app.getState() || {};
    function of(kind) {
      var list = s[kind] && Array.isArray(s[kind].tunnels) ? s[kind].tunnels : [];
      return list.map(function (x) { return { kind: kind, t: x }; });
    }
    return of("ssh").concat(of("frp"));
  }

  function find(kind, id) {
    var hit = null;
    lists().forEach(function (x) { if (x.kind === kind && x.t.id === id) hit = x.t; });
    return hit;
  }

  function hostPort(host, port) {
    host = String(host || "");
    return (host.indexOf(":") >= 0 ? "[" + host + "]" : host) + ":" + (port || "");
  }

  // frpc names a proxy's phase in words ("start error"); the table has them with '_'.
  function statusText(status) {
    var code = String(status || "").replace(/ /g, "_");
    var text = codeText(code);
    return text === code ? String(status || "") : text;
  }

  function statusClass(status) {
    switch (status) {
      case "connected": case "listening": case "running": return "st-listening";
      case "disabled": case "stopped": return "st-idle";
      case "connecting": case "waiting": case "new": case "wait start": return "st-pending";
      default: return "st-problem";
    }
  }

  function itemView(head, route, x) {
    return { head: head, route: route, status: statusText(x.status), cls: statusClass(x.status),
             detail: x.detail ? codeText(x.detail) : "" };
  }

  function itemsOf(kind, x) {
    var out = [];
    if (kind === "ssh") {
      (x.forwards || []).forEach(function (f) {
        var target = f.target || {};
        var local = f.dir === "local";
        var at = (local ? f.listen : f.bind) || {};
        out.push(itemView(local ? "-L" : "-R", hostPort(at.addr, at.port) + " → " + hostPort(target.host, target.port), f));
      });
      return out;
    }
    (x.proxies || []).forEach(function (p) {
      var local = p.local || {};
      var where = p.remotePort ? ":" + p.remotePort
        : (p.customDomains || []).concat(p.subdomain ? [p.subdomain] : []).join(", ");
      out.push(itemView(String(p.type).toUpperCase(), p.name + ": " + hostPort(local.host, local.port) +
                        (where ? " → " + where : ""), p));
    });
    (x.visitors || []).forEach(function (v) {
      var listen = v.listen || {};
      out.push(itemView(String(v.type).toUpperCase(), v.name + ": " + hostPort(listen.addr, listen.port) + " → " +
                        v.serverName, v));
    });
    return out;
  }

  // ---- Cards -------------------------------------------------------------------------------
  // A card's part is built again only when what it shows has changed: a poll must not take a
  // button from under the pointer, nor the focus or a selected fingerprint.
  function part(card, name, shown, build) {
    var key = JSON.stringify(shown);
    var p = card.parts[name];
    if (p.key === key) return;
    p.key = key;
    p.node.replaceChildren();
    build(p.node);
  }

  function makeCard(id) {
    var card = { root: el("article", "card tunnel"), parts: {} };
    card.root.setAttribute("data-tunnel-id", id);
    ["head", "status", "live", "hostkey", "items"].forEach(function (n) {
      card.parts[n] = { node: el("div", "t-" + n), key: "" };
      card.root.appendChild(card.parts[n].node);
    });
    return card;
  }

  // A button that sends one write and takes no second click until it is answered: the second
  // would be refused ("nothing to confirm"), and the page would show that as a failure.
  function action(text, cls, path, body) {
    var b = app.button(text, cls, function () {
      b.disabled = true;
      app.write(path, body || {}).then(function () { b.disabled = false; });
    });
    return b;
  }

  function buildHead(node, kind, v) {
    var name = el("strong", "t-name", v.name);
    node.appendChild(name);
    node.appendChild(el("span", "badge", kind.toUpperCase()));
    node.appendChild(el("span", "spacer"));
    var path = "api/" + kind + "/" + v.id;
    if (v.asking) {
      node.appendChild(el("span", "muted", t("delete_tunnel_confirm")));
      var yes = action(t("yes"), "small danger", path + "/delete");
      yes.addEventListener("click", function () { delete pendingDelete[v.id]; });
      node.appendChild(yes);
      node.appendChild(app.button(t("no"), "small", function () {
        delete pendingDelete[v.id];
        render();
      }));
      return;
    }
    // The buttons hold only the id: the tunnel is looked up when they are clicked.
    node.appendChild(app.button(t("edit"), "small", function () {
      var cur = find(kind, v.id);
      if (cur) openEditor(kind, cur);
    }));
    node.appendChild(app.button(v.enabled ? t("disable") : t("enable"), "small", function () {
      var cur = find(kind, v.id);
      if (cur) app.write(path + (cur.enabled ? "/disable" : "/enable"), {});
    }));
    node.appendChild(app.button(t("delete"), "small danger", function () {
      pendingDelete[v.id] = true;
      render();
    }));
  }

  function buildHostKey(node, v) {
    if (!v.ask) return;
    var box = el("div", v.ask === "new" ? "warn" : "error");
    box.setAttribute("role", "alert");  // it appears on its own: a screen reader is told
    box.appendChild(el("p", "", t(v.ask === "new" ? "hk_new" : "hk_changed", { s: v.server })));
    box.appendChild(el("code", "fingerprint", v.fingerprint));
    var path = "api/ssh/" + v.id + "/hostkey/";
    var b = v.ask === "new"
      ? action(t("hk_confirm"), "primary", path + "confirm", { fingerprint: v.fingerprint })
      : action(t("hk_forget"), "danger", path + "forget");
    // Not at once: a click meant for what stood here before must not answer a question that has
    // only just appeared, or a fingerprint that has just changed.
    b.disabled = true;
    setTimeout(function () { b.disabled = false; }, 1000);
    box.appendChild(b);
    node.appendChild(box);
  }

  function renderCard(kind, x) {
    var card = cards[x.id];
    if (!card) { card = makeCard(x.id); cards[x.id] = card; }
    var lang = document.documentElement.lang;
    var server = x.server || {};
    var where = hostPort(server.host, server.port);
    var head = { id: x.id, name: x.name, enabled: x.enabled, asking: !!pendingDelete[x.id], lang: lang };
    part(card, "head", head, function (n) { buildHead(n, kind, head); });

    var detail = [x.detail ? codeText(x.detail) : "", x.note || ""].filter(Boolean).join(" · ");
    var status = { text: statusText(x.status), cls: statusClass(x.status), detail: detail,
                   route: (kind === "ssh" ? x.user + "@" : "") + where, egress: app.egressText(x) };
    part(card, "status", [status, lang], function (n) {
      n.appendChild(el("span", status.cls, status.text));
      if (status.detail) n.appendChild(el("span", "muted", status.detail));
      n.appendChild(el("span", "", status.route));
      n.appendChild(el("span", "muted", t("f_egress") + ": " + status.egress));
    });

    var bytes = kind === "ssh" ? x.session || {} : x;
    var live = "↑ " + app.formatBytes(bytes.bytesUp) + "  ↓ " + app.formatBytes(bytes.bytesDown);
    var wait = Math.ceil((Number(x.retryAt) - Date.now()) / 1000);
    if (x.status === "retrying" && wait > 0) live += "  ·  " + t("retry_in", { n: wait });
    if (kind === "ssh") {
      var total = 0;
      (x.forwards || []).forEach(function (f) { total += Number((f.stats || {}).totalConnections) || 0; });
      if (total) live += "  ·  " + t("conns_total", { t: total });
    }
    var liveNode = card.parts.live.node;
    if (liveNode.textContent !== live) liveNode.textContent = live;

    var ask = x.status === "hostkey_unconfirmed" ? "new" : x.status === "hostkey_mismatch" ? "changed" : "";
    var hk = { id: x.id, ask: ask, server: where, fingerprint: x.offeredFingerprint || "", lang: lang };
    part(card, "hostkey", ask ? hk : lang, function (n) { buildHostKey(n, hk); });

    var items = itemsOf(kind, x);
    part(card, "items", items, function (n) {
      items.forEach(function (i) {
        var row = el("div", "t-item");
        row.appendChild(el("span", "badge", i.head));
        row.appendChild(el("span", "t-route", i.route));
        row.appendChild(el("span", i.cls, i.status));
        if (i.detail) row.appendChild(el("span", "muted", i.detail));
        n.appendChild(row);
      });
    });
    return card;
  }

  function render() {
    var box = $("tunnelCards");
    var all = lists();
    var seen = {};
    all.forEach(function (x, i) {
      seen[x.t.id] = true;
      var root = renderCard(x.kind, x.t).root;
      if (box.children[i] !== root) box.insertBefore(root, box.children[i] || null);
    });
    Object.keys(cards).forEach(function (id) {
      if (seen[id]) return;
      cards[id].root.remove();
      delete cards[id];
      delete pendingDelete[id];
    });
    $("noTunnels").hidden = all.length !== 0;
  }

  function banners(add) {
    var state = app.getState() || {};
    var s = (state.ssh && state.ssh.store) || {};
    if (s.corrupt) {
      add(s.corruptFile ? t("bt_corrupt", { c: codeText(s.code), f: s.corruptFile })
                        : t("bt_corrupt_kept", { c: codeText(s.code) }), true);
    } else if (s.locked) {
      add(t("bt_locked", { c: codeText(s.code) }), true);
    }
  }

  // ---- Rows of a form ------------------------------------------------------------------------
  function field(labelKey, control, cls) {
    var label = el("label", cls || "");
    label.appendChild(el("span", "", t(labelKey)));
    label.appendChild(control);
    return label;
  }
  function input(name, type, value) {
    var i = el("input");
    i.type = type;
    i.setAttribute("data-f", name);
    i.spellcheck = false;
    if (type === "password") i.autocomplete = "new-password";
    if (type === "number") { i.min = 1; i.max = 65535; }
    i.value = value === undefined || value === null ? "" : value;
    return i;
  }
  function select(name, options, value) {
    var s = el("select");
    s.setAttribute("data-f", name);
    options.forEach(function (o) { s.appendChild(app.option(o[0], o[1])); });
    s.value = value;
    return s;
  }
  function check(name, labelKey, value) {
    var label = el("label", "check");
    var c = el("input");
    c.type = "checkbox";
    c.checked = !!value;
    c.setAttribute("data-f", name);
    label.appendChild(c);
    label.appendChild(el("span", "", t(labelKey)));
    return { root: label, input: c };
  }

  // The warning and the tick for a listen address beyond loopback.
  function lanWarning(addr, acknowledged) {
    var box = el("div", "warn");
    box.appendChild(el("p", "", t("lan_warning_tunnel")));
    var ack = check("lanAck", "lan_ack", acknowledged);
    box.appendChild(ack.root);
    function update() { box.hidden = addr.value === "127.0.0.1"; }
    addr.addEventListener("change", update);
    update();
    return { root: box, update: update, given: function () { return addr.value !== "127.0.0.1" && ack.input.checked; } };
  }

  // Adds a row to `list`; `row` is { root, body() }.
  function addRow(list, box, row) {
    row.root.appendChild(app.button(t("remove"), "small danger", function () {
      list.splice(list.indexOf(row), 1);
      row.root.remove();
    }));
    list.push(row);
    box.appendChild(row.root);
  }

  function forwardRow(f) {
    f = f || { dir: "local" };
    var at = (f.dir === "remote" ? f.bind : f.listen) || {};
    var target = f.target || {};
    var root = el("fieldset", "item");
    var grid = el("div", "grid");
    var dir = select("dir", [["local", t("dir_local")], ["remote", t("dir_remote")]], f.dir);
    var listen = select("listenAddr", []);
    app.fillListenAddrs(listen, f.dir === "local" ? at.addr : "127.0.0.1");
    var bind = input("bindAddr", "text", f.dir === "remote" ? at.addr : "127.0.0.1");
    var port = input("port", "number", at.port);
    var host = input("targetHost", "text", target.host);
    var tport = input("targetPort", "number", target.port);
    var lan = lanWarning(listen, f.lanAck);
    var listenField = field("f_listen_addr", listen), bindField = field("f_bind_addr", bind);
    var portField = field("f_listen_port", port), hostField = field("f_target_host", host);
    [field("f_dir", dir, "wide"), listenField, bindField, portField, hostField, field("f_target_port", tport)]
      .forEach(function (n) { grid.appendChild(n); });
    root.appendChild(grid);
    root.appendChild(lan.root);
    function update() {
      var local = dir.value === "local";
      listenField.hidden = !local;
      bindField.hidden = local;
      portField.firstChild.textContent = t(local ? "f_listen_port" : "f_bind_port");
      hostField.firstChild.textContent = t(local ? "f_target_host" : "f_target_ip");
      if (local) lan.update(); else lan.root.hidden = true;
    }
    dir.addEventListener("change", update);
    update();
    return {
      root: root,
      body: function () {
        var out = { dir: dir.value, target: { host: host.value.trim(), port: app.num(tport.value) } };
        if (f.id) out.id = f.id;  // the same forward, changed
        if (dir.value === "local") {
          out.listen = { addr: listen.value, port: app.num(port.value) };
          out.lanAck = lan.given();
        } else {
          out.bind = { addr: bind.value.trim(), port: app.num(port.value) };
        }
        return out;
      }
    };
  }

  // A proxy's or visitor's key: the plugin finds the stored one by the item's name, so "leave
  // empty to keep it" holds only while the name is the stored one.
  function secretField(item, name) {
    var s = input("secret", "password", "");
    function update() { s.placeholder = item.secretSet && name.value === item.name ? t("secret_kept") : ""; }
    name.addEventListener("input", update);
    update();
    return s;
  }

  function proxyRow(p) {
    p = p || { type: "tcp", local: { host: "127.0.0.1" } };
    var local = p.local || {};
    var root = el("fieldset", "item");
    var grid = el("div", "grid");
    var name = input("name", "text", p.name);
    var type = select("type", FRP_TYPES.map(function (x) { return [x, x.toUpperCase()]; }), p.type);
    var lhost = input("localHost", "text", local.host);
    var lport = input("localPort", "number", local.port);
    var rport = input("remotePort", "number", p.remotePort);
    var domains = input("domains", "text", (p.customDomains || []).join(", "));
    var sub = input("subdomain", "text", p.subdomain);
    var secret = secretField(p, name);
    var fields = {
      rport: field("f_remote_port_frp", rport),
      domains: field("f_domains", domains, "wide"),
      sub: field("f_subdomain", sub),
      secret: field("f_secret", secret)
    };
    [field("f_name", name), field("f_type", type), field("f_local_ip", lhost), field("f_local_port", lport),
     fields.rport, fields.domains, fields.sub, fields.secret].forEach(function (n) { grid.appendChild(n); });
    root.appendChild(grid);
    function has(what) {
      var k = type.value;
      return what === "port" ? k === "tcp" || k === "udp" : what === "web" ? k === "http" || k === "https"
        : k === "stcp" || k === "xtcp";
    }
    function update() {
      fields.rport.hidden = !has("port");
      fields.domains.hidden = fields.sub.hidden = !has("web");
      fields.secret.hidden = !has("secret");
    }
    type.addEventListener("change", update);
    update();
    return {
      root: root,
      body: function () {
        var out = { name: name.value.trim(), type: type.value,
                    local: { host: lhost.value.trim(), port: app.num(lport.value) } };
        if (has("port")) out.remotePort = app.num(rport.value);
        if (has("web")) {
          out.customDomains = domains.value.split(/[\s,，]+/).filter(Boolean);
          out.subdomain = sub.value.trim();
        }
        if (has("secret") && secret.value) out.secret = secret.value;
        return out;
      }
    };
  }

  function visitorRow(v) {
    v = v || { type: "stcp", listen: { addr: "127.0.0.1" } };
    var at = v.listen || {};
    var root = el("fieldset", "item");
    var grid = el("div", "grid");
    var name = input("name", "text", v.name);
    var type = select("type", [["stcp", "STCP"], ["xtcp", "XTCP"]], v.type);
    var server = input("serverName", "text", v.serverName);
    var secret = secretField(v, name);
    var listen = select("listenAddr", []);
    app.fillListenAddrs(listen, at.addr);
    var port = input("port", "number", at.port);
    var lan = lanWarning(listen, v.lanAck);
    [field("f_name", name), field("f_type", type), field("f_server_name", server), field("f_secret", secret),
     field("f_listen_addr", listen), field("f_listen_port", port)].forEach(function (n) { grid.appendChild(n); });
    root.appendChild(grid);
    root.appendChild(lan.root);
    return {
      root: root,
      body: function () {
        var out = { name: name.value.trim(), type: type.value, serverName: server.value.trim(),
                    listen: { addr: listen.value, port: app.num(port.value) }, lanAck: lan.given() };
        if (secret.value) out.secret = secret.value;
        return out;
      }
    };
  }

  // ---- The editors ----------------------------------------------------------------------------
  function updateAuth() {
    var key = $("sAuth").value === "key";
    $("sSecretRow").hidden = key;
    $("sKeyRow").hidden = $("sKeyFileRow").hidden = $("sPassRow").hidden = !key;
  }

  function updateHint(kind) {
    var state = app.getState() || {};
    var v = $(kind === "ssh" ? "sEgress" : "pEgress").value;
    var text = app.egressHint(v, false);
    if (v === "direct" && state.hosted && state.egressPermitted === false) text = t("eg_hint_permission");
    var hint = $(kind === "ssh" ? "sEgressHint" : "pEgressHint");
    hint.textContent = text;
    hint.hidden = text === "";
  }

  function fillEgress(kind, current) {
    app.fillEgress($(kind === "ssh" ? "sEgress" : "pEgress"), current, false);
    updateHint(kind);
  }

  function clearSecrets() {
    ["sSecret", "sKey", "sPass", "pToken"].forEach(function (id) { $(id).value = ""; });
    $("sKeyFile").value = "";
    rows = { forwards: [], proxies: [], visitors: [] };
    ["sForwards", "pProxies", "pVisitors"].forEach(function (id) { $(id).replaceChildren(); });
  }

  function close() {
    editing = null;
    $("sshEditor").hidden = $("frpEditor").hidden = true;
    clearSecrets();
  }

  function openEditor(kind, x) {
    close();
    app.closeRuleEditor();
    editing = { kind: kind, id: x ? x.id : "" };
    var mine = editing;
    var server = (x && x.server) || {};
    var egress = app.egressValue(x);
    if (kind === "ssh") {
      var auth = (x && x.auth) || { kind: "password" };
      $("sTitle").textContent = t(x ? "edit_ssh" : "new_ssh");
      $("sName").value = x ? x.name : "";
      $("sHost").value = server.host || "";
      $("sPort").value = server.port || 22;
      $("sUser").value = x ? x.user : "";
      $("sAuth").value = auth.kind;
      $("sSecret").placeholder = auth.kind === "password" && auth.secretSet ? t("secret_kept") : "";
      $("sKey").placeholder = auth.kind === "key" && auth.secretSet ? t("secret_kept") : "";
      $("sPass").placeholder = auth.passphraseSet ? t("secret_kept") : "";
      $("sEnabled").checked = x ? x.enabled !== false : true;
      ((x && x.forwards) || []).forEach(function (f) { addRow(rows.forwards, $("sForwards"), forwardRow(f)); });
      updateAuth();
    } else {
      $("pTitle").textContent = t(x ? "edit_frp" : "new_frp");
      $("pName").value = x ? x.name : "";
      $("pFrpc").value = x ? x.frpcPath : "";
      $("pHost").value = server.host || "";
      $("pPort").value = server.port || 7000;
      $("pToken").placeholder = x && x.tokenSet ? t("secret_kept") : "";
      $("pClearToken").checked = false;
      $("pClearTokenRow").hidden = !(x && x.tokenSet);
      $("pToken").disabled = false;
      $("pTls").checked = x ? x.tls !== false : true;
      $("pEnabled").checked = x ? x.enabled !== false : true;
      ((x && x.proxies) || []).forEach(function (p) { addRow(rows.proxies, $("pProxies"), proxyRow(p)); });
      ((x && x.visitors) || []).forEach(function (v) { addRow(rows.visitors, $("pVisitors"), visitorRow(v)); });
    }
    $(kind === "ssh" ? "sError" : "pError").hidden = true;
    fillEgress(kind, egress);
    $(kind + "Editor").hidden = false;
    $(kind === "ssh" ? "sName" : "pName").focus();
    app.refreshNodes(true).then(function () {
      if (editing === mine) fillEgress(kind, $(kind === "ssh" ? "sEgress" : "pEgress").value || egress);
    });
  }

  function bodies(list) { return list.map(function (r) { return r.body(); }); }

  function sshBody() {
    var auth = { kind: $("sAuth").value };
    if (auth.kind === "password") {
      if ($("sSecret").value) auth.secret = $("sSecret").value;
    } else {
      if ($("sKey").value.trim()) auth.secret = $("sKey").value;
      // A new key comes with its own passphrase, also when that is none: the old key's must
      // not stay. Without a new key the field, if used, changes the stored one's passphrase.
      if (auth.secret || $("sPass").value) auth.passphrase = $("sPass").value;
    }
    return {
      name: $("sName").value, enabled: $("sEnabled").checked,
      server: { host: $("sHost").value.trim(), port: app.num($("sPort").value) },
      user: $("sUser").value, auth: auth, egress: app.egressOf($("sEgress").value), forwards: bodies(rows.forwards)
    };
  }

  function frpBody() {
    var out = {
      name: $("pName").value, enabled: $("pEnabled").checked,
      frpcPath: $("pFrpc").value.trim().replace(/^"(.*)"$/, "$1"),  // Explorer's "Copy as path" quotes it
      server: { host: $("pHost").value.trim(), port: app.num($("pPort").value) },
      tls: $("pTls").checked, egress: app.egressOf($("pEgress").value),
      proxies: bodies(rows.proxies), visitors: bodies(rows.visitors)
    };
    if ($("pClearToken").checked) out.token = "";
    else if ($("pToken").value) out.token = $("pToken").value;
    return out;
  }

  function submit(kind, ev) {
    ev.preventDefault();
    if (!editing || editing.kind !== kind) return;
    var mine = editing;
    var save = $(kind === "ssh" ? "sSave" : "pSave");
    var error = $(kind === "ssh" ? "sError" : "pError");
    function fail(text) {
      if (editing !== mine) { app.toast(text, true); return; }
      error.textContent = text;
      error.hidden = false;
    }
    save.disabled = true;  // a second click must not add a second tunnel
    app.postJson("api/" + kind + (mine.id ? "/" + mine.id : ""), kind === "ssh" ? sshBody() : frpBody())
      .then(function (res) {
        if (res.status !== 200) { fail(app.errorOf(res)); return null; }
        if (editing === mine) close();
        app.toast(t("saved"), false);
        return app.reload();
      })
      .catch(function () { fail(t("b_offline")); })
      .then(function () { save.disabled = false; });
  }

  function readKeyFile() {
    var file = $("sKeyFile").files[0];
    if (!file) return;
    if (file.size > 16384) { $("sKeyFile").value = ""; app.toast(codeText("ssh_bad_key"), true); return; }
    var mine = editing;
    file.text().then(function (text) { if (editing === mine) $("sKey").value = text; });
  }

  // ---- Start -----------------------------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", function () {
    $("addSsh").addEventListener("click", function () { openEditor("ssh", null); });
    $("addFrp").addEventListener("click", function () { openEditor("frp", null); });
    $("sshForm").addEventListener("submit", function (ev) { submit("ssh", ev); });
    $("frpForm").addEventListener("submit", function (ev) { submit("frp", ev); });
    $("sCancel").addEventListener("click", close);
    $("pCancel").addEventListener("click", close);
    $("sAuth").addEventListener("change", updateAuth);
    $("sKeyFile").addEventListener("change", readKeyFile);
    $("sEgress").addEventListener("change", function () { updateHint("ssh"); });
    $("pEgress").addEventListener("change", function () { updateHint("frp"); });
    $("pClearToken").addEventListener("change", function () { $("pToken").disabled = $("pClearToken").checked; });
    $("addForward").addEventListener("click", function () { addRow(rows.forwards, $("sForwards"), forwardRow(null)); });
    $("addProxy").addEventListener("click", function () { addRow(rows.proxies, $("pProxies"), proxyRow(null)); });
    $("addVisitor").addEventListener("click", function () { addRow(rows.visitors, $("pVisitors"), visitorRow(null)); });
  });

  app.register({ render: render, banners: banners, close: close });
})();
