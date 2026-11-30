#include "sbxstate/archive.hpp"
#include "sbxstate/memory_snapshot.hpp"

#include <chrono>
#include <charconv>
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
        "SbxState - Tier A disk archive and experimental memory capture utility\n"
        "Usage:\n"
        "  SbxState pack <box-dir> <output.sbxstate|output.sbxbase> [--baseline] [--box-name NAME] [--app-name NAME] [--target-json FILE] [--memory-snapshot DIR]\n"
        "  SbxState verify <archive>\n"
        "  SbxState extract <archive> <new-destination-dir>\n"
        "  SbxState restore-tier-a <archive> <box-dir> --apply --confirm-processes-stopped --confirm-registry-unloaded\n"
        "  SbxState save-baseline <box-dir> <baseline-store-dir> --name NAME --memo TEXT --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-generations N]\n"
        "  SbxState reset-to-baseline <box-dir> <baseline.sbxbase> --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-backups N] [--max-wait-ms N]\n"
        "  SbxState reset-registry-only <box-dir> --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-backups N] [--max-wait-ms N]\n"
        "  SbxState restore-registry-backup <box-dir> <backup-dir> --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-wait-ms N]\n"
        "  SbxState capture-memory <pid> <new-snapshot-dir> --acknowledge-sensitive-data\n\n"
        "Extract refuses to replace an existing destination. It writes to a sibling staging directory,\n"
        "validates checksums, then atomically renames the complete result into place.\n"
        "Tier A restore is a prototype: only box/ is applied and the old directory is retained as .sbxbak.\n"
        "The process-stop/hive-unload switches are caller attestations, not Sandboxie checks; use test folders only.\n"
        "Baseline reset keeps the previous box in a sibling .sbxbak generation and never auto-deletes old backups.\n"
        "Registry-only reset moves RegHive and RegHive.LOG* to a private sibling backup; it does not check Sandboxie state.\n"
        "Per-file ACLs, alternate streams, hardlinks, timestamps, and file attributes are not archived.\n";
    std::cout << "Memory capture is experimental, contains sensitive process data, and is not restorable.\n";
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
        else if ((arg == "--box-name" || arg == "--app-name" || arg == "--target-json" || arg == "--memory-snapshot") && i + 1 < args.size()) {
            const std::string& value = args[++i];
            if (arg == "--box-name") options.box_name = value;
            else if (arg == "--app-name") options.app_name = value;
            else if (arg == "--target-json") target_file = value;
            else options.memory_snapshot_directory = value;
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
    if (result.value.kind == sbxstate::ArchiveKind::Baseline && !result.value.baseline_name.empty()) {
        std::cout << "Baseline: " << result.value.baseline_name << '\n'
                  << "Memo: " << result.value.baseline_memo << '\n';
    }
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

// SBXSTATE: Tier A is the only restore path enabled until memory restore passes its safety gates.
int RestoreTierA(const std::vector<std::string>& args) {
    if (args.size() != 7 || args[4] != "--apply" ||
        args[5] != "--confirm-processes-stopped" ||
        args[6] != "--confirm-registry-unloaded") {
        PrintUsage();
        return 2;
    }
    Log("tier-a restore started archive=" + args[2] + " destination=" + args[3]);
    sbxstate::TierARestoreOptions options;
    options.confirm_all_box_processes_stopped = true;
    options.confirm_registry_hives_unloaded = true;
    const auto result = sbxstate::RestoreTierAFromArchive(args[2], args[3], options);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Tier A prototype applied (box/ only; memory ignored; target process not started).\n"
              << "Warning: process/hive flags were caller attestations; this CLI did not verify Sandboxie state.\n"
              << "Per-file ACLs and metadata are not archived; restored entries inherit the destination root policy.\n";
    if (result.value.previous_box_backed_up) {
        std::cout << "Previous box preserved at: " << result.value.backup_directory << '\n';
    } else {
        std::cout << "No previous box directory existed; no backup was needed.\n";
    }
    Log("tier-a restore completed kind=" +
        std::string(result.value.kind == sbxstate::ArchiveKind::State ? "sbxstate" : "sbxbase") +
        " box-bytes=" + std::to_string(result.value.box_payload_bytes) +
        " backup=" + (result.value.previous_box_backed_up ? result.value.backup_directory : "none"));
    return 0;
}

bool ParseUint32Option(const std::string& text, std::uint32_t& value) {
    if (text.empty()) return false;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto parsed = std::from_chars(begin, end, value, 10);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

int SaveBaselineCommand(const std::vector<std::string>& args) {
    if (args.size() < 11) { PrintUsage(); return 2; }
    sbxstate::BaselineSaveOptions options;
    bool apply = false;
    bool saw_name = false;
    bool saw_memo = false;
    for (std::size_t i = 4; i < args.size(); ++i) {
        if (args[i] == "--apply") apply = true;
        else if (args[i] == "--confirm-processes-stopped") options.confirm_all_box_processes_stopped = true;
        else if (args[i] == "--confirm-registry-unloaded") options.confirm_registry_hives_unloaded = true;
        else if ((args[i] == "--name" || args[i] == "--memo" || args[i] == "--max-generations") && i + 1 < args.size()) {
            const std::string option = args[i];
            const std::string value = args[++i];
            if (option == "--name") { options.name = value; saw_name = true; }
            else if (option == "--memo") { options.memo = value; saw_memo = true; }
            else if (!ParseUint32Option(value, options.max_generations)) {
                std::cerr << "Invalid numeric option value.\n";
                return 2;
            }
        } else {
            std::cerr << "Unknown or incomplete option: " << args[i] << '\n';
            return 2;
        }
    }
    if (!apply || !saw_name || !saw_memo) { PrintUsage(); return 2; }
    options.pack_options.kind = sbxstate::ArchiveKind::Baseline;
    options.pack_options.box_name = fs::u8path(args[2]).filename().u8string();
    Log("save baseline started box=" + args[2] + " store=" + args[3] + " name=" + options.name);
    const auto result = sbxstate::SaveBaseline(args[2], args[3], options);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Baseline saved: " << result.value.archive_file << '\n'
              << "Name: " << result.value.name << '\n'
              << "Memo: " << result.value.memo << '\n';
    Log("save baseline completed archive=" + result.value.archive_file + " name=" + result.value.name);
    return 0;
}

int ResetToBaselineCommand(const std::vector<std::string>& args) {
    if (args.size() < 7) { PrintUsage(); return 2; }
    sbxstate::TierARestoreOptions options;
    bool apply = false;
    for (std::size_t i = 4; i < args.size(); ++i) {
        if (args[i] == "--apply") apply = true;
        else if (args[i] == "--confirm-processes-stopped") options.confirm_all_box_processes_stopped = true;
        else if (args[i] == "--confirm-registry-unloaded") options.confirm_registry_hives_unloaded = true;
        else if ((args[i] == "--max-backups" || args[i] == "--max-wait-ms") && i + 1 < args.size()) {
            const std::string option = args[i];
            std::uint32_t value = 0;
            if (!ParseUint32Option(args[++i], value)) {
                std::cerr << "Invalid numeric option value.\n";
                return 2;
            }
            if (option == "--max-backups") options.max_backup_generations = value;
            else options.max_wait_ms = value;
        } else {
            std::cerr << "Unknown or incomplete option: " << args[i] << '\n';
            return 2;
        }
    }
    if (!apply) { PrintUsage(); return 2; }
    Log("reset to baseline started box=" + args[2] + " archive=" + args[3]);
    const auto result = sbxstate::ResetAppToBaseline(args[3], args[2], options);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Baseline applied to box/ only; memory ignored and no process was launched.\n"
              << "Caller attestations were accepted but Sandboxie state was not inspected.\n"
              << "Previous box preserved at: " << result.value.backup_directory << '\n';
    Log("reset to baseline completed backup=" + result.value.backup_directory +
        " bytes=" + std::to_string(result.value.box_payload_bytes));
    return 0;
}

int ResetRegistryOnlyCommand(const std::vector<std::string>& args) {
    if (args.size() < 6 || args[3] != "--apply" ||
        args[4] != "--confirm-processes-stopped" || args[5] != "--confirm-registry-unloaded") {
        PrintUsage();
        return 2;
    }
    sbxstate::RegistryMaintenanceOptions options;
    for (std::size_t i = 6; i < args.size(); ++i) {
        if ((args[i] == "--max-backups" || args[i] == "--max-wait-ms") && i + 1 < args.size()) {
            const std::string option = args[i];
            std::uint32_t value = 0;
            if (!ParseUint32Option(args[++i], value)) {
                std::cerr << "Invalid numeric option value.\n";
                return 2;
            }
            if (option == "--max-backups") options.max_backup_generations = value;
            else options.max_wait_ms = value;
        } else {
            std::cerr << "Unknown or incomplete option: " << args[i] << '\n';
            return 2;
        }
    }
    options.confirm_all_box_processes_stopped = true;
    options.confirm_registry_hives_unloaded = true;
    Log("reset registry-only started box=" + args[2]);
    const auto result = sbxstate::ResetRegistryOnly(args[2], options);
    if (!result.ok) { PrintError(result.error); return 1; }
    if (result.value.files_processed == 0) {
        std::cout << "No RegHive or RegHive.LOG* files were found; nothing changed.\n";
    } else {
        std::cout << "Registry files moved to backup: " << result.value.backup_directory
                  << " (files=" << result.value.files_processed << ", bytes=" << result.value.bytes_processed << ")\n";
    }
    Log("reset registry-only completed files=" + std::to_string(result.value.files_processed) +
        " bytes=" + std::to_string(result.value.bytes_processed) +
        " backup=" + (result.value.backup_directory.empty() ? "none" : result.value.backup_directory));
    return 0;
}

int RestoreRegistryBackupCommand(const std::vector<std::string>& args) {
    if (args.size() < 7 || args[4] != "--apply" ||
        args[5] != "--confirm-processes-stopped" || args[6] != "--confirm-registry-unloaded") {
        PrintUsage();
        return 2;
    }
    sbxstate::RegistryMaintenanceOptions options;
    for (std::size_t i = 7; i < args.size(); ++i) {
        if (args[i] == "--max-wait-ms" && i + 1 < args.size()) {
            if (!ParseUint32Option(args[++i], options.max_wait_ms)) {
                std::cerr << "Invalid numeric option value.\n";
                return 2;
            }
        } else {
            std::cerr << "Unknown or incomplete option: " << args[i] << '\n';
            return 2;
        }
    }
    options.confirm_all_box_processes_stopped = true;
    options.confirm_registry_hives_unloaded = true;
    Log("restore registry backup started box=" + args[2] + " backup=" + args[3]);
    const auto result = sbxstate::RestoreRegistryOnlyBackup(args[2], args[3], options);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Registry backup restored (files=" << result.value.files_processed
              << ", bytes=" << result.value.bytes_processed << ").\n";
    if (!result.value.warning.empty()) {
        std::cerr << "Warning: " << result.value.warning << '\n';
        Log("warning " + result.value.warning);
    }
    Log("restore registry backup completed files=" + std::to_string(result.value.files_processed) +
        " bytes=" + std::to_string(result.value.bytes_processed));
    return 0;
}

#ifdef _WIN32
bool IsSameUserAndSession(HANDLE process) {
    HANDLE current_token = nullptr;
    HANDLE target_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &current_token) ||
        !OpenProcessToken(process, TOKEN_QUERY, &target_token)) {
        if (current_token != nullptr) CloseHandle(current_token);
        if (target_token != nullptr) CloseHandle(target_token);
        return false;
    }
    DWORD current_size = 0;
    DWORD target_size = 0;
    (void)GetTokenInformation(current_token, TokenUser, nullptr, 0, &current_size);
    (void)GetTokenInformation(target_token, TokenUser, nullptr, 0, &target_size);
    std::vector<std::uint8_t> current_buffer(current_size);
    std::vector<std::uint8_t> target_buffer(target_size);
    const bool tokens_read = current_size != 0 && target_size != 0 &&
        GetTokenInformation(current_token, TokenUser, current_buffer.data(), current_size, &current_size) &&
        GetTokenInformation(target_token, TokenUser, target_buffer.data(), target_size, &target_size);
    bool same_user = false;
    if (tokens_read) {
        const auto* current_user = reinterpret_cast<const TOKEN_USER*>(current_buffer.data());
        const auto* target_user = reinterpret_cast<const TOKEN_USER*>(target_buffer.data());
        same_user = EqualSid(current_user->User.Sid, target_user->User.Sid) != FALSE;
    }
    CloseHandle(current_token);
    CloseHandle(target_token);

    DWORD current_session = 0;
    DWORD target_session = 0;
    const DWORD target_pid = GetProcessId(process);
    return same_user && target_pid != 0 &&
        ProcessIdToSessionId(GetCurrentProcessId(), &current_session) &&
        ProcessIdToSessionId(target_pid, &target_session) && current_session == target_session;
}

int CaptureMemory(const std::vector<std::string>& args) {
    if (args.size() != 5 || args[4] != "--acknowledge-sensitive-data") { PrintUsage(); return 2; }
    std::uint32_t process_id = 0;
    const char* begin = args[2].data();
    const char* end = begin + args[2].size();
    const auto parsed = std::from_chars(begin, end, process_id, 10);
    if (parsed.ec != std::errc{} || parsed.ptr != end || process_id == 0) {
        std::cerr << "Invalid process ID.\n";
        return 2;
    }
    constexpr DWORD access = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION |
                             PROCESS_VM_READ | PROCESS_SUSPEND_RESUME | PROCESS_DUP_HANDLE;
    HANDLE process = OpenProcess(access, FALSE, process_id);
    if (process == nullptr) {
        std::cerr << "Cannot open process with required query/read/suspend/duplicate-handle rights (Win32=" << GetLastError() << ").\n";
        return 1;
    }
    if (!IsSameUserAndSession(process)) {
        CloseHandle(process);
        std::cerr << "Memory capture is restricted to a process owned by the current user in the current session.\n";
        return 1;
    }
    Log("memory capture started pid=" + std::to_string(process_id));
    const auto result = sbxstate::CaptureProcessMemorySnapshot(process, args[3]);
    CloseHandle(process);
    if (!result.ok) { PrintError(result.error); return 1; }
    std::cout << "Memory data captured under: " << args[3]
              << " (payload-regions=" << result.value.payload_regions
              << ", private-regions=" << result.value.private_regions
              << ", writable-image-regions=" << result.value.writable_image_regions
              << ", mapped-regions=" << result.value.mapped_regions
              << ", bytes=" << result.value.bytes_saved
              << ", skipped=" << result.value.bytes_skipped
              << ", handles=" << result.value.handle_count
              << ", handle-metadata-complete=" << (result.value.handles_metadata_complete ? "yes" : "no")
              << ", complete=" << (result.value.capture_complete ? "yes" : "no")
              << ", restore-ready=no)\n";
    Log("memory capture completed pid=" + std::to_string(process_id) +
        " payload-regions=" + std::to_string(result.value.payload_regions) +
        " private-regions=" + std::to_string(result.value.private_regions) +
        " writable-image-regions=" + std::to_string(result.value.writable_image_regions) +
        " mapped-regions=" + std::to_string(result.value.mapped_regions) +
        " handles=" + std::to_string(result.value.handle_count) +
        " handle-metadata-complete=" + (result.value.handles_metadata_complete ? "true" : "false") +
        " complete=" + (result.value.capture_complete ? "true" : "false"));
    if (result.value.mapped_regions != 0) {
        const std::string warning =
            "MEM_MAPPED bytes were captured as data; shared-section relationships are not preserved";
        std::cerr << "Warning: " << warning << ".\n";
        Log("warning " + warning);
    }
    if (!result.value.handles_metadata_complete) {
        const std::string warning =
            "some process handle metadata could not be queried; handles are recorded for inspection only and cannot be restored";
        std::cerr << "Warning: " << warning << ".\n";
        Log("warning " + warning);
    }
    return 0;
}
#else
int CaptureMemory(const std::vector<std::string>&) {
    std::cerr << "Memory capture is available only on Windows.\n";
    return 2;
}
#endif

int Run(const std::vector<std::string>& args) {
    if (args.size() < 2) { PrintUsage(); return 2; }
    const std::string& command = args[1];
    if (command == "help" || command == "--help" || command == "-h") { PrintUsage(); return 0; }
    if (command == "pack") return Pack(args);
    if (command == "verify") return Verify(args);
    if (command == "extract") return Extract(args);
    if (command == "restore-tier-a") return RestoreTierA(args);
    if (command == "save-baseline") return SaveBaselineCommand(args);
    if (command == "reset-to-baseline") return ResetToBaselineCommand(args);
    if (command == "reset-registry-only") return ResetRegistryOnlyCommand(args);
    if (command == "restore-registry-backup") return RestoreRegistryBackupCommand(args);
    if (command == "capture-memory") return CaptureMemory(args);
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
