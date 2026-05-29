#include <windows.h>
#include <iostream>
#include <string>

int main() {
    // 1. Проверка детектора реестра
    std::cout << "Attempting to modify registry (Autorun)..." << std::endl;
    HKEY hKey;
    const char* path = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

    if (RegOpenKeyExA(HKEY_CURRENT_USER, path, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        const char* value = "C:\\Windows\\System32\\calc.exe"; // Просто открываем калькулятор
        if (RegSetValueExA(hKey, "TestAlert", 0, REG_SZ, (const BYTE*)value, strlen(value) + 1) == ERROR_SUCCESS) {
            std::cout << "[+] Registry modified. Check your monitor!" << std::endl;
        }
        else {
            std::cout << "[-] Failed to set registry value. Try running as Admin." << std::endl;
        }
        RegCloseKey(hKey);
    }

    // 2. Проверка детектора пути (Temp)
    // Чтобы этот тест сработал, скомпилируй этот .exe, 
    // назови его "TestVirus.exe" и вручную закинь в %TEMP%
    // (обычно C:\Users\Имя\AppData\Local\Temp), затем запусти.

    std::cout << "\nCurrent process path check:" << std::endl;
    char buffer[MAX_PATH];
    GetModuleFileNameA(NULL, buffer, MAX_PATH);
    std::cout << "Running from: " << buffer << std::endl;

    std::cout << "\nPress Enter to exit and clean up..." << std::endl;
    std::cin.get();

    // Очистка за собой
    if (RegOpenKeyExA(HKEY_CURRENT_USER, path, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        RegDeleteValueA(hKey, "TestAlert");
    }

    return 0;
}