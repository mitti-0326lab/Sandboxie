#include "sbxstate/archive.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fs = std::filesystem;

namespace {

void PrintUsage() {
    std::cout <<
        "SbxState - Tier A disk/registry archive utility\n"
        "Usage:\n"
        "  SbxState pack <box-dir> <output.sbxstate|output.sbxbase> [--baseline] [--box-name NAME] [--app-name NAME] [--target-json FILE]\n"
        "  SbxState verify <archive>\n"
        "  SbxState extract <archive> <new-destination-dir>\n\n"
        "Extract refuses to replace an existing destination. It writes to a sibling staging directory,\n"
        "validates checksums, then atomically renames the complete result into place.\n";
}

fs::path LogPath() {
#ifdef _WIN32
    const wchar_t* local = ::_wgetenv(L"LOCALAPPDATA");
    if (local != nullptr && *local != L'\0') return fs::path(local) / L"SbxState" / L"logs";
#endif
    const char* home = std::getenv("HOME");
    if (home != nullptr && *home != '\0') return fs::u8path(home) / ".local" / "state" / "sbxstate" / "logs";
    return fs::current_path() / "sbxstate-logs";
}

void Log(const std::string& message) {
    std::error_code ec;
    const fs::path dir = LogPath();
    fs::create_directories(dir, ec);
    if (ec) return;
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    const fs::path file = dir / "sbxstate-cli.log";
    std::ofstream out(file, std::ios::app);
    if (out) out << static_cast<long long>(now) << " " << message << '\n';
}

void PrintError(const sbxstate::ErrorInfo& error) {
    std::cerr << "Error[" << sbxstate::ErrorCodeName(error.code) << "]: " << error.message;
    if (error.native_code != 0) std::cerr << " (native=" << error.native_code << ")";
    std::cerr << '\n';
    Log(std::string("error ") + sbxstate::ErrorCodeName(error.code) + " native=" +
        std::to_string(error.native_code) + " message=" + error.message);
}

bool ReadFile(const std::string& path, std::string& content) {
    std::ifstream in(fs::u8path(path), std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    const auto length = static_cast<std::streamoff>(in.tellg());
    if (length < 0 || length > 4 * 1024 * 1024) return false;
    in.seekg(0, std::ios::beg);
    content.resize(static_cast<std::size_t>(length));
    if (!content.empty()) in.read(content.data(), static_cast<std::streamsize>(content.size()));
    return in.good() || in.eof();
}

int Pack(const std::vector<std::string>& args) {
    if (args.size() < 4) { PrintUsage(); return 2; }
    sbxstate::PackOptions options;
    std::string target_file;
    for (std::size_t i = 4; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--baseline") options.kind = sbxstate::ArchiveKind::Baseline;
        else if ((arg == "--box-name" || arg == "--app-name" || arg == "--target-json") && i + 1 < args.size()) {
            const std::string& value = args[++i];
            if (arg == "--box-name") options.box_name = value;
            else if (arg == "--app-name") options.app_name = value;
            else target_file = value;
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << '\n';
            PrintUsage();
            return 2;
        }
    }
    if (!target_file.empty() && !ReadFile(target_file, options.target_json)) {
        std::cerr << "Cannot read target JSON (maximum 4 MiB): " << target_file << '\n';
        return 2;
    }
    Log("pack started input=" + args[2] + " output=" + args[3]);
    const auto result = sbxstate::PackDirectory(args[2], args[3], options);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Archive created: " << args[3] << " (" << (options.kind == sbxstate::ArchiveKind::State ? "sbxstate" : "sbxbase") << ")\n";
    Log("pack completed output=" + args[3]);
    return 0;
}

int Verify(const std::vector<std::string>& args) {
    if (args.size() != 3) { PrintUsage(); return 2; }
    Log("verify started archive=" + args[2]);
    const auto result = sbxstate::VerifyArchive(args[2]);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Valid " << (result.value.kind == sbxstate::ArchiveKind::State ? ".sbxstate" : ".sbxbase")
              << " archive; entries=" << result.value.entries.size()
              << ", uncompressed-bytes=" << result.value.total_uncompressed_bytes << '\n';
    Log("verify completed entries=" + std::to_string(result.value.entries.size()));
    return 0;
}

int Extract(const std::vector<std::string>& args) {
    if (args.size() != 4) { PrintUsage(); return 2; }
    Log("extract started archive=" + args[2] + " destination=" + args[3]);
    const auto result = sbxstate::ExtractArchive(args[2], args[3]);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Extracted and verified to: " << args[3] << '\n';
    Log("extract completed destination=" + args[3]);
    return 0;
}

int Run(const std::vector<std::string>& args) {
    if (args.size() < 2) { PrintUsage(); return 2; }
    const std::string& command = args[1];
    if (command == "help" || command == "--help" || command == "-h") { PrintUsage(); return 0; }
    if (command == "pack") return Pack(args);
    if (command == "verify") return Verify(args);
    if (command == "extract") return Extract(args);
    std::cerr << "Unknown command: " << command << '\n';
    PrintUsage();
    return 2;
}

#ifdef _WIN32
bool WideToUtf8(const wchar_t* input, std::string& output) {
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input, -1, nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    std::vector<char> buffer(static_cast<std::size_t>(required));
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input, -1, buffer.data(), required, nullptr, nullptr) <= 0) return false;
    output.assign(buffer.data(), static_cast<std::size_t>(required - 1));
    return true;
}
#endif

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** wide_argv) {
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
    std::vector<std::string> converted;
    converted.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        std::string value;
        if (!WideToUtf8(wide_argv[i], value)) {
            std::cerr << "Could not convert a command-line argument to UTF-8.\n";
            return 2;
        }
        converted.push_back(std::move(value));
    }
    return Run(converted);
}
#else
int main(int argc, char** argv) {
    std::vector<std::string> args;
    args.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) args.emplace_back(argv[i]);
    return Run(args);
}
#endif
