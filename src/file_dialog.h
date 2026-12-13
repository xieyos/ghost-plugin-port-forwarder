// Windows' "open file" dialog.
#pragma once

#include <windows.h>

#include <string>

namespace pf {

// Shows the dialog on the calling thread, which must not be the UI's (it waits for the user), and
// returns the chosen file's full path, "" when none was chosen. `owner` (may be null) takes no
// input meanwhile. `pattern` such as L"*.exe"; null = every file.
std::wstring ChooseFile(HWND owner, const std::wstring& title, const wchar_t* pattern);

}  // namespace pf
