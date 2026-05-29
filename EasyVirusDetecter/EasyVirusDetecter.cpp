#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <vector>
#include <string>

struct Watcher {
    std::string path;
    HKEY hKey;
    HANDLE hEvent;
};
bool silence = true;
std::vector<Watcher> watchers;
std::vector<HANDLE> events;

void InitWarning(std::string string)
{
    if (silence)
    {
        std::cout << "\033[33m" + string + "\033[0m" << std::endl;
    }
}
void ErrorWarning(std::string string)
{
    if (silence)
    {
        std::cout << "\033[38;5;88m" + string + "\033[0m" << std::endl;
        std::cerr << string << std::endl;
    }
}
void VirusWarning(std::string string)
{
    if (silence)
    {
        std::cout << "\033[31m" + string + "\033[0m" << std::endl;
    }
}
void NotificationWarning(std::string string)
{
    if (silence)
    {
        std::cout << "\033[38;5;208m" + string + "\033[0m" << std::endl;
    }
}
void SuccessfulWarning(std::string string)
{
    if (silence)
    {
        std::cout << "\033[32m" + string + "\033[0m" << std::endl;
    }
}

void InitChangeRegist() {
    InitWarning(" -Initializing the registry key...");
    std::vector<std::string> registryPaths = {
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"
    };

    for (const auto& path : registryPaths) {
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, path.c_str(), 0, KEY_NOTIFY, &hKey) == ERROR_SUCCESS) {
            HANDLE hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
            if (RegNotifyChangeKeyValue(hKey, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, hEvent, TRUE) == ERROR_SUCCESS) {
                watchers.push_back({ path, hKey, hEvent });
                events.push_back(hEvent);
            }
            else {
                CloseHandle(hEvent);
                RegCloseKey(hKey);
            }
        }
    }

    if (events.empty()) {
        ErrorWarning("Critical error: Unable to track any keys.");
        exit(1);
    }
    else
    {
        SuccessfulWarning(" -Initialization complete");
    }
}
void WaitDetectionChangeRegist()
{
    DWORD dwWait = WaitForMultipleObjects((DWORD)events.size(), events.data(), FALSE, INFINITE);

    if (dwWait >= WAIT_OBJECT_0 && dwWait < (WAIT_OBJECT_0 + (DWORD)events.size())) {
        int index = dwWait - WAIT_OBJECT_0;

        VirusWarning("\n[!] SUSPICIOUS CHANGE!");
        VirusWarning("Branch: HKCU\\" + watchers[index].path);
        ResetEvent(watchers[index].hEvent);
        RegNotifyChangeKeyValue(watchers[index].hKey, TRUE,
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
            watchers[index].hEvent, TRUE);
    }
}
void CheckProcessesActivity() {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            std::wcout << L"\033[38;5;208mName: " << pe32.szExeFile << "\033[0m";
            HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe32.th32ProcessID);
            if (hProcess) {
                wchar_t fullPath[MAX_PATH];
                DWORD size = MAX_PATH;

                if (QueryFullProcessImageNameW(hProcess, 0, fullPath, &size)) {
                    std::wcout << L" | Path: " << fullPath;
                    std::wstring pathStr = fullPath;
                    if (pathStr.find(L"\\Temp\\") != std::wstring::npos) {
                        std::wcout << L"\033[31m[!] SUSPICIOUS: Launching from Temp\033[0m";
                    }
                }
                CloseHandle(hProcess);
            }
            else {
                std::wcout << L"\033[38;5;88m | Path: [Access restricted]\033[0m";
            }

            std::wcout << std::endl;

        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
}

int main(int argc, char* argv[]) {
    if (argc > 1)
    {
        if (argv[1] == "s")
        {
            silence = false;
        }
    }
    InitWarning("Starting registry monitoring...");

    InitChangeRegist();
    NotificationWarning("Start monitoring:");
    while (true) {
        WaitDetectionChangeRegist();
        CheckProcessesActivity();
    }

    for (auto& w : watchers) {
        CloseHandle(w.hEvent);
        RegCloseKey(w.hKey);
    }

    return 0;
}