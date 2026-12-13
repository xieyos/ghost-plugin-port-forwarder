#include "gui_tunnel_page.h"

#include "file_dialog.h"
#include "gui_json.h"
#include "secret_store.h"  // kMaxSecretBytes
#include "util_str.h"

#include <windows.h>

#include <chrono>
#include <cstdio>
#include <thread>
#include <utility>

namespace pf {

using namespace gui_slint;

namespace {

constexpr uint64_t kReadMs = 1000;

uint64_t UnixMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

template <typename T>
std::shared_ptr<slint::VectorModel<T>> NewModel() {
    return std::make_shared<slint::VectorModel<T>>();
}

template <typename T>
void RemoveRow(const std::shared_ptr<slint::VectorModel<T>>& model, int index) {
    if (index >= 0 && static_cast<size_t>(index) < model->row_count()) model->erase(static_cast<size_t>(index));
}

// The text of a private key file, "" when it cannot be read, is too large to be one or is not
// text.
std::string ReadKeyFile(const std::wstring& path) {
    std::string text;
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return text;
    char buf[4096];
    size_t n;
    while (text.size() <= kMaxSecretBytes && (n = fread(buf, 1, sizeof(buf), f)) > 0) text.append(buf, n);
    fclose(f);
    SecureZeroMemory(buf, sizeof(buf));
    const bool isText = !text.empty() && text.size() <= kMaxSecretBytes && text.find('\0') == std::string::npos &&
                        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                            nullptr, 0) > 0;
    if (!isText) SecureWipe(&text);
    return text;
}

}  // namespace

GuiTunnelPage::GuiTunnelPage(slint::ComponentHandle<MainWindow> win, GuiLang lang, PostFn post, ToastFn toast,
                             ErrorFn error, ToUiFn toUi)
    : win_(std::move(win)),
      lang_(lang),
      post_(std::move(post)),
      toast_(std::move(toast)),
      error_(std::move(error)),
      toUi_(std::move(toUi)),
      tunnels_(NewModel<TunnelRow>()),
      listenLabels_(NewModel<slint::SharedString>()),
      egressLabels_(NewModel<slint::SharedString>()),
      forwards_(NewModel<ForwardRow>()),
      proxies_(NewModel<ProxyRow>()),
      visitors_(NewModel<VisitorRow>()) {
    const TunnelUi& ui = Ui();
    ui.set_tunnels(tunnels_);
    ui.set_listen_labels(listenLabels_);
    ui.set_egress_labels(egressLabels_);
    ui.set_forwards(forwards_);
    ui.set_proxies(proxies_);
    ui.set_visitors(visitors_);

    ui.on_add([this](bool ssh) { Open(ssh, nullptr); });
    ui.on_edit([this](slint::SharedString id) {
        bool ssh = false;
        const json* t = Find(U(id), &ssh);
        if (t) Open(ssh, t);
    });
    ui.on_toggle([this](slint::SharedString id) {
        bool ssh = false;
        const json* t = Find(U(id), &ssh);
        if (!t) return;
        Write((ssh ? "api/ssh/" : "api/frp/") + U(id) + (gui_json::Bool(*t, "enabled") ? "/disable" : "/enable"), "");
    });
    ui.on_delete_tunnel([this](slint::SharedString id) {
        bool ssh = false;
        if (Find(U(id), &ssh)) Write((ssh ? "api/ssh/" : "api/frp/") + U(id) + "/delete", "");
    });
    ui.on_confirm_host_key([this](slint::SharedString id, slint::SharedString fingerprint) {
        if (!MayAnswer(U(id))) return;
        Write("api/ssh/" + U(id) + "/hostkey/confirm", DumpSafe(json{{"fingerprint", U(fingerprint)}}));
    });
    ui.on_forget_host_key([this](slint::SharedString id) {
        if (MayAnswer(U(id))) Write("api/ssh/" + U(id) + "/hostkey/forget", "");
    });
    ui.on_choose_key([this] {
        Choose(T("选择私钥文件", "Choose the private key"), nullptr, [this](const std::wstring& path) {
            std::string text = ReadKeyFile(path);
            if (text.empty()) {
                toast_(GuiCodeText("ssh_bad_key", lang_), true);
                return;
            }
            Ui().set_key(S(text));
            SecureWipe(&text);
        });
    });
    ui.on_choose_frpc([this] {
        Choose(T("选择 frpc.exe", "Choose frpc.exe"), L"*.exe",
               [this](const std::wstring& path) { Ui().set_frpc_path(S(WideToUtf8(path))); });
    });
    // {} everywhere: Slint's generated structs leave their numbers unset otherwise.
    ui.on_add_forward([this] {
        ForwardRow f{};
        f.bind = "127.0.0.1";
        forwards_->push_back(f);
    });
    ui.on_add_proxy([this] {
        ProxyRow p{};
        p.local_host = "127.0.0.1";
        proxies_->push_back(p);
    });
    ui.on_add_visitor([this] { visitors_->push_back(VisitorRow{}); });
    ui.on_remove_forward([this](int i) { RemoveRow(forwards_, i); });
    ui.on_remove_proxy([this](int i) { RemoveRow(proxies_, i); });
    ui.on_remove_visitor([this](int i) { RemoveRow(visitors_, i); });
    ui.on_save([this] { Save(); });
    ui.on_close([this] { Close(); });
}

void GuiTunnelPage::OnState(const json& state) {
    state_ = state;
    std::vector<TunnelRow> rows;
    std::map<std::string, std::shared_ptr<slint::VectorModel<TunnelItem>>> items;
    std::map<std::string, Asked> asked;
    for (const GuiTunnelRow& x : BuildGuiTunnels(state_, UnixMs(), lang_)) {
        TunnelRow row{};
        row.id = S(x.id);
        row.ssh = x.ssh;
        row.enabled = x.enabled;
        row.name = S(x.name);
        row.server = S(x.server);
        row.address = S(x.address);
        row.egress = S(x.egress);
        row.status = S(x.status);
        row.detail = S(x.detail);
        row.kind = x.kind;
        row.up = S(x.up);
        row.down = S(x.down);
        row.host_key = x.hostKey;
        row.fingerprint = S(x.fingerprint);

        std::vector<TunnelItem> list;
        for (const GuiTunnelItem& i : x.items) {
            TunnelItem item{};
            item.text = S(i.text);
            item.status = S(i.status);
            item.detail = S(i.detail);
            item.kind = i.kind;
            list.push_back(std::move(item));
        }
        auto known = items_.find(x.id);
        auto model = known != items_.end() ? known->second : NewModel<TunnelItem>();
        SyncModel(model, list);
        items[x.id] = model;
        row.items = model;

        if (x.hostKey) {
            const std::string question = std::to_string(x.hostKey) + x.fingerprint;
            auto before = asked_.find(x.id);
            asked[x.id] = before != asked_.end() && before->second.fingerprint == question
                              ? before->second
                              : Asked{question, GetTickCount64()};
        }
        rows.push_back(std::move(row));
    }
    items_ = std::move(items);
    asked_ = std::move(asked);
    SyncModel(tunnels_, rows);
    // A question about a tunnel that is gone does not linger.
    const std::string pending = U(Ui().get_pending_delete());
    bool ssh = false;
    if (!pending.empty() && !Find(pending, &ssh)) Ui().set_pending_delete(slint::SharedString());
}

const json* GuiTunnelPage::Find(const std::string& id, bool* ssh) const {
    for (const bool kind : {true, false}) {
        for (const json& t : gui_json::Arr(gui_json::Obj(state_, kind ? "ssh" : "frp"), "tunnels")) {
            if (gui_json::Str(t, "id") != id) continue;
            *ssh = kind;
            return &t;
        }
    }
    return nullptr;
}

bool GuiTunnelPage::MayAnswer(const std::string& id) const {
    auto it = asked_.find(id);
    return it != asked_.end() && GetTickCount64() - it->second.since >= kReadMs;
}

void GuiTunnelPage::Write(const std::string& path, const std::string& body) {
    post_(path, body, [this](const GuiReply& r) {
        const bool ok = r.status == 200;
        toast_(ok ? T("已保存", "Saved") : error_(r), !ok);
    });
}

// ---- The editors ------------------------------------------------------------------------------

int GuiTunnelPage::ListenIndex(const std::string& addr) {
    for (size_t i = 0; i < listen_.size(); ++i) {
        if (listen_[i].value == addr) return static_cast<int>(i);
    }
    if (addr.empty()) return 0;
    listen_.push_back(GuiListenChoices(json::array(), addr, lang_).back());  // marked as gone
    return static_cast<int>(listen_.size()) - 1;
}

std::string GuiTunnelPage::ListenAddr(int index) const {
    return index >= 0 && static_cast<size_t>(index) < listen_.size() ? listen_[static_cast<size_t>(index)].value
                                                                      : std::string("127.0.0.1");
}

void GuiTunnelPage::Close() {
    const TunnelUi& ui = Ui();
    ++opened_;
    ui.set_editor(0);
    ui.set_form_error(slint::SharedString());
    ui.set_password(slint::SharedString());
    ui.set_key(slint::SharedString());
    ui.set_passphrase(slint::SharedString());
    ui.set_token(slint::SharedString());
    ui.set_clear_token(false);
    forwards_->clear();
    proxies_->clear();
    visitors_->clear();
}

void GuiTunnelPage::Open(bool ssh, const json* tunnel) {
    Close();
    win_->set_editor_open(false);
    const TunnelUi& ui = Ui();
    ui.set_pending_delete(slint::SharedString());
    editingId_ = tunnel ? gui_json::Str(*tunnel, "id") : std::string();
    ui.set_editing_new(!tunnel);
    listen_ = GuiListenChoices(gui_json::Arr(state_, "localAddrs"), std::string(), lang_);
    egress_ = GuiEgressChoices(tunnel ? gui_json::Obj(*tunnel, "egress") : json::object(), lang_);
    std::vector<slint::SharedString> labels;
    for (const GuiChoice& c : egress_) labels.push_back(S(c.label));
    SyncModel(egressLabels_, labels);
    if (ssh) {
        OpenSsh(tunnel);
    } else {
        OpenFrp(tunnel);
    }
    labels.clear();
    for (const GuiChoice& c : listen_) labels.push_back(S(c.label));
    SyncModel(listenLabels_, labels);
    ui.set_editor(ssh ? 1 : 2);
}

void GuiTunnelPage::OpenSsh(const json* tunnel) {
    const TunnelUi& ui = Ui();
    const GuiSshForm f = GuiSshFormFrom(tunnel);
    ui.set_name(S(f.name));
    ui.set_host(S(f.host));
    ui.set_port(S(f.port));
    ui.set_user(S(f.user));
    ui.set_auth(f.key ? 1 : 0);
    ui.set_password_set(f.secretSet && !f.key);
    ui.set_key_set(f.secretSet && f.key);
    ui.set_passphrase_set(f.passphraseSet);
    ui.set_egress(f.egress == "direct" ? 0 : 1);  // the list is direct, and the tunnel's own
    ui.set_enabled(f.enabled);
    for (const GuiForwardForm& w : f.forwards) {
        ForwardRow r{};
        r.id = S(w.id);
        r.dir = w.remote ? 1 : 0;
        r.listen = w.remote ? 0 : ListenIndex(w.addr);
        r.bind = S(w.remote ? w.addr : std::string("127.0.0.1"));
        r.port = S(w.port);
        r.target_host = S(w.targetHost);
        r.target_port = S(w.targetPort);
        r.lan_ack = w.lanAck;
        forwards_->push_back(r);
    }
}

void GuiTunnelPage::OpenFrp(const json* tunnel) {
    const TunnelUi& ui = Ui();
    const GuiFrpForm f = GuiFrpFormFrom(tunnel);
    ui.set_name(S(f.name));
    ui.set_host(S(f.host));
    ui.set_port(S(f.port));
    ui.set_frpc_path(S(f.frpcPath));
    ui.set_token_set(f.tokenSet);
    ui.set_tls(f.tls);
    ui.set_egress(f.egress == "direct" ? 0 : 1);
    ui.set_enabled(f.enabled);
    for (const GuiProxyForm& p : f.proxies) {
        ProxyRow r{};
        r.name = S(p.name);
        r.type = p.type;
        r.local_host = S(p.localHost);
        r.local_port = S(p.localPort);
        r.remote_port = S(p.remotePort);
        r.domains = S(p.domains);
        r.subdomain = S(p.subdomain);
        if (p.secretSet) r.stored_as = S(p.name);
        proxies_->push_back(r);
    }
    for (const GuiVisitorForm& v : f.visitors) {
        VisitorRow r{};
        r.name = S(v.name);
        r.type = v.type;
        r.server_name = S(v.serverName);
        if (v.secretSet) r.stored_as = S(v.name);
        r.listen = ListenIndex(v.addr);
        r.port = S(v.port);
        r.lan_ack = v.lanAck;
        visitors_->push_back(r);
    }
}

json GuiTunnelPage::SshBody() const {
    const TunnelUi& ui = Ui();
    GuiSshForm f;
    f.name = U(ui.get_name());
    f.host = U(ui.get_host());
    f.port = U(ui.get_port());
    f.user = U(ui.get_user());
    f.key = ui.get_auth() == 1;
    f.secret = U(f.key ? ui.get_key() : ui.get_password());
    f.passphrase = U(ui.get_passphrase());
    const int e = ui.get_egress();
    if (e >= 0 && static_cast<size_t>(e) < egress_.size()) f.egress = egress_[static_cast<size_t>(e)].value;
    f.enabled = ui.get_enabled();
    for (size_t i = 0; i < forwards_->row_count(); ++i) {
        const ForwardRow r = *forwards_->row_data(i);
        GuiForwardForm w;
        w.id = U(r.id);
        w.remote = r.dir == 1;
        w.addr = w.remote ? U(r.bind) : ListenAddr(r.listen);
        w.port = U(r.port);
        w.targetHost = U(r.target_host);
        w.targetPort = U(r.target_port);
        w.lanAck = r.lan_ack;
        f.forwards.push_back(std::move(w));
    }
    json body = GuiSshFormToBody(f);
    SecureWipe(&f.secret);
    SecureWipe(&f.passphrase);
    return body;
}

json GuiTunnelPage::FrpBody() const {
    const TunnelUi& ui = Ui();
    GuiFrpForm f;
    f.name = U(ui.get_name());
    f.host = U(ui.get_host());
    f.port = U(ui.get_port());
    f.frpcPath = U(ui.get_frpc_path());
    f.token = U(ui.get_token());
    f.clearToken = ui.get_clear_token();
    f.tls = ui.get_tls();
    const int e = ui.get_egress();
    if (e >= 0 && static_cast<size_t>(e) < egress_.size()) f.egress = egress_[static_cast<size_t>(e)].value;
    f.enabled = ui.get_enabled();
    for (size_t i = 0; i < proxies_->row_count(); ++i) {
        const ProxyRow r = *proxies_->row_data(i);
        GuiProxyForm p;
        p.name = U(r.name);
        p.type = r.type;
        p.localHost = U(r.local_host);
        p.localPort = U(r.local_port);
        p.remotePort = U(r.remote_port);
        p.domains = U(r.domains);
        p.subdomain = U(r.subdomain);
        p.secret = U(r.secret);
        f.proxies.push_back(std::move(p));
    }
    for (size_t i = 0; i < visitors_->row_count(); ++i) {
        const VisitorRow r = *visitors_->row_data(i);
        GuiVisitorForm v;
        v.name = U(r.name);
        v.type = r.type;
        v.serverName = U(r.server_name);
        v.secret = U(r.secret);
        v.addr = ListenAddr(r.listen);
        v.port = U(r.port);
        v.lanAck = r.lan_ack;
        f.visitors.push_back(std::move(v));
    }
    json body = GuiFrpFormToBody(f);
    SecureWipe(&f.token);
    return body;
}

void GuiTunnelPage::Save() {
    const bool ssh = Ui().get_editor() == 1;
    const std::string path = std::string(ssh ? "api/ssh" : "api/frp") + (editingId_.empty() ? "" : "/" + editingId_);
    const uint64_t mine = opened_;
    post_(path, DumpSafe(ssh ? SshBody() : FrpBody()), [this, mine](const GuiReply& r) {
        const bool open = opened_ == mine;
        if (r.status == 200) {
            if (open) Close();
            toast_(T("已保存", "Saved"), false);
        } else if (open) {
            Ui().set_form_error(S(error_(r)));
        } else {
            toast_(error_(r), true);
        }
    });
}

void GuiTunnelPage::Choose(const std::string& title, const wchar_t* pattern,
                           std::function<void(const std::wstring&)> done) {
    const HWND owner = GetActiveWindow();
    const uint64_t mine = opened_;
    const ToUiFn toUi = toUi_;
    // Detached: the dialog waits for the user, who may close the plugin meanwhile. Then the
    // process ends with the dialog open, and `toUi` runs nothing. Until then, this object lives.
    std::thread([this, owner, mine, toUi, pattern, done = std::move(done), wide = Utf8ToWide(title)] {
        const std::wstring path = ChooseFile(owner, wide, pattern);
        if (path.empty()) return;
        toUi([this, mine, done, path] {
            if (opened_ == mine) done(path);
        });
    }).detach();
}

}  // namespace pf
