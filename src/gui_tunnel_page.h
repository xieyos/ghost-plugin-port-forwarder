// The window's Tunnels tab (src/gui/tunnels.slint): copies gui_tunnels.h's rows into its models
// and its forms into the bodies of api/ssh and api/frp. UI thread only.
#pragma once

#include "gui.h"
#include "gui_slint.h"
#include "gui_tunnels.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace pf {

class GuiTunnelPage {
public:
    // A write; `done` gets its answer, after which OnState follows.
    using PostFn = std::function<void(const std::string& path, const std::string& body,
                                      std::function<void(const GuiReply&)> done)>;
    using ToastFn = std::function<void(const std::string& text, bool error)>;
    using ErrorFn = std::function<std::string(const GuiReply&)>;
    // Runs a function on the UI thread; false when the window is gone, and then never.
    using ToUiFn = std::function<bool(std::function<void()>)>;

    GuiTunnelPage(slint::ComponentHandle<MainWindow> win, GuiLang lang, PostFn post, ToastFn toast, ErrorFn error,
                  ToUiFn toUi);
    GuiTunnelPage(const GuiTunnelPage&) = delete;
    GuiTunnelPage& operator=(const GuiTunnelPage&) = delete;

    void OnState(const json& state);  // api/state's body
    void Close();                     // the editor, and every secret typed into it

private:
    const json* Find(const std::string& id, bool* ssh) const;
    void Open(bool ssh, const json* tunnel);
    void OpenSsh(const json* tunnel);
    void OpenFrp(const json* tunnel);
    void Save();
    json SshBody() const;
    json FrpBody() const;
    void Write(const std::string& path, const std::string& body);
    // True when the question about this tunnel's fingerprint has been on the screen long enough
    // to have been read as it is now.
    bool MayAnswer(const std::string& id) const;
    // Choose a file off the UI thread; `done` runs here if the same editor is still open.
    void Choose(const std::string& title, const wchar_t* pattern, std::function<void(const std::wstring&)> done);
    int ListenIndex(const std::string& addr);  // adds an address that is gone to the list
    std::string ListenAddr(int index) const;
    std::string T(const char* zh, const char* en) const { return lang_ == GuiLang::Zh ? zh : en; }
    const TunnelUi& Ui() const { return win_->global<TunnelUi>(); }

    struct Asked {
        std::string fingerprint;
        uint64_t since = 0;  // GetTickCount64
    };

    slint::ComponentHandle<MainWindow> win_;
    GuiLang lang_;
    PostFn post_;
    ToastFn toast_;
    ErrorFn error_;
    ToUiFn toUi_;
    json state_;
    std::shared_ptr<slint::VectorModel<TunnelRow>> tunnels_;
    // One model per tunnel, kept: a new one would rebuild the card's list on every poll.
    std::map<std::string, std::shared_ptr<slint::VectorModel<TunnelItem>>> items_;
    std::map<std::string, Asked> asked_;
    std::shared_ptr<slint::VectorModel<slint::SharedString>> listenLabels_;
    std::shared_ptr<slint::VectorModel<slint::SharedString>> egressLabels_;
    std::shared_ptr<slint::VectorModel<ForwardRow>> forwards_;
    std::shared_ptr<slint::VectorModel<ProxyRow>> proxies_;
    std::shared_ptr<slint::VectorModel<VisitorRow>> visitors_;
    std::vector<GuiChoice> listen_;
    std::vector<GuiChoice> egress_;
    std::string editingId_;  // "" = a new tunnel
    uint64_t opened_ = 0;    // counts editors: an answer for an earlier one is not this one's
};

}  // namespace pf
