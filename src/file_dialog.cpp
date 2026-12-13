#include "file_dialog.h"

#include <objbase.h>
#include <shobjidl.h>

namespace pf {

std::wstring ChooseFile(HWND owner, const std::wstring& title, const wchar_t* pattern) {
    std::wstring path;
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(co)) return path;
    IFileOpenDialog* dialog = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog)))) {
        FILEOPENDIALOGOPTIONS options = 0;
        dialog->GetOptions(&options);
        // Not added to the recent documents: one of these files is a private key.
        dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_DONTADDTORECENT);
        dialog->SetTitle(title.c_str());
        if (pattern) {
            const COMDLG_FILTERSPEC filter = {pattern, pattern};
            dialog->SetFileTypes(1, &filter);
        }
        IShellItem* item = nullptr;
        if (SUCCEEDED(dialog->Show(owner)) && SUCCEEDED(dialog->GetResult(&item))) {
            PWSTR name = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &name))) {
                path = name;
                CoTaskMemFree(name);
            }
            item->Release();
        }
        dialog->Release();
    }
    CoUninitialize();
    return path;
}

}  // namespace pf
