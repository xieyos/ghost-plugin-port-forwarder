// What the two files compiled against Slint share (gui.cpp, gui_tunnel_page.cpp).
#pragma once

// The generated header and Slint's own are not held to this project's /W4 /WX: included
// with angle brackets, they are external headers (/external:anglebrackets /external:W0).
#ifdef _MSC_VER
#pragma warning(push, 0)
#endif
#include <main_window.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace pf {
namespace gui_slint {

inline slint::SharedString S(const std::string& s) { return slint::SharedString(std::string_view(s)); }
inline std::string U(const slint::SharedString& s) { return std::string(std::string_view(s)); }

// The model holds `next` afterwards; rows that did not change are left alone, so that the
// list keeps its scroll position and its buttons their hover state across polls.
template <typename T>
void SyncModel(const std::shared_ptr<slint::VectorModel<T>>& model, const std::vector<T>& next) {
    const size_t have = model->row_count();
    for (size_t i = 0; i < next.size() && i < have; ++i) {
        if (!(*model->row_data(i) == next[i])) model->set_row_data(i, next[i]);
    }
    for (size_t i = have; i < next.size(); ++i) model->push_back(next[i]);
    for (size_t i = have; i > next.size(); --i) model->erase(i - 1);
}

}  // namespace gui_slint
}  // namespace pf
