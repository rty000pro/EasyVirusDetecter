#include <Windows.h>
#include <iostream>
#include <algorithm>
#include <vector>
#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;

// Используйте уникальную сигнатуру. MZ (4D 5A) — это не вирус, это любой EXE.
const std::vector<unsigned char> virusSignature = { 0xDE, 0xAD, 0xBE, 0xEF };

void DetectionBinaryVirus(const std::string& diskPath) {
    // Используем directory_options, чтобы не вылетать на системных папках
    auto options = fs::directory_options::skip_permission_denied;

    for (auto it = fs::recursive_directory_iterator(diskPath, options); it != fs::recursive_directory_iterator(); ++it) {
        try {
            if (!it->is_regular_file()) continue;

            std::ifstream file(it->path(), std::ios::binary);
            if (!file) continue;

            // Читаем файл по частям (буфером), а не целиком
            const size_t bufferSize = 4096;
            std::vector<unsigned char> buffer(bufferSize);
            bool found = false;

            while (file.read(reinterpret_cast<char*>(buffer.data()), buffer.size()) || file.gcount() > 0) {
                auto dataEnd = buffer.begin() + file.gcount();
                auto found_it = std::search(buffer.begin(), dataEnd, virusSignature.begin(), virusSignature.end());

                if (found_it != dataEnd) {
                    found = true;
                    break;
                }
            }

            if (found) {
                std::cout << "\033[31m[VIRUS] " << it->path().string() << "\033[0m" << std::endl;
            }
            else {
                // Выводим только часть пути, чтобы не спамить в консоль слишком быстро
                std::cout << "\033[32m[OK] " << it->path()<< "\033[0m" << std::endl;
            }
        }
        catch (const std::exception& e) {
            std::cerr << "[ERROR]: " << it->path() << " (" << e.what() << ")" << std::endl;
        }
    }
}

int main() {
    // Укажите конкретную папку для теста, чтобы не ждать вечность
    std::string path;
    std::cout << "Please Enter path to scan:";
    std::cin >> path;
    path.erase(std::remove(path.begin(), path.end(), '\"'), path.end());
    DetectionBinaryVirus(path);
    return 0;
}