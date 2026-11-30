#include "sbxstate/memory_snapshot.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {
int failures = 0;

void Check(bool condition, const char* name) {
    if (condition) std::cout << "[PASS] " << name << '\n';
    else { std::cerr << "[FAIL] " << name << '\n'; ++failures; }
}

std::string ReadText(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

bool HasJsonNumberAfter(const std::string& json, const std::string& key, std::size_t start) {
    std::size_t position = json.find(key, start);
    if (position == std::string::npos) return false;
    position += key.size();
    while (position < json.size() && (json[position] == ' ' || json[position] == '\t' ||
                                      json[position] == '\r' || json[position] == '\n')) ++position;
    return position < json.size() && json[position] >= '0' && json[position] <= '9';
}

bool WriteText(const fs::path& path, const std::string& value) {
    std::ofstream output(path, std::ios::binary);
    output.write(value.data(), static_cast<std::streamsize>(value.size()));
    return static_cast<bool>(output);
}

bool HasAllZeroPageBlob(const fs::path& root, std::uint64_t page_size) {
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec) || ec || it->file_size(ec) != page_size || ec) continue;
        const std::string bytes = ReadText(it->path());
        if (bytes.size() == page_size && std::all_of(bytes.begin(), bytes.end(),
                [](unsigned char value) { return value == 0; })) return true;
    }
    return false;
}

bool IsUnsupportedWow64Capture() {
    SYSTEM_INFO native_system{};
    GetNativeSystemInfo(&native_system);
    BOOL current_process_wow64 = FALSE;
    return sizeof(void*) == 4 &&
        native_system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 &&
        IsWow64Process(GetCurrentProcess(), &current_process_wow64) != FALSE &&
        current_process_wow64 != FALSE;
}

bool HasPrefixEntry(const fs::path& parent, const std::wstring& prefix) {
    std::error_code ec;
    for (fs::directory_iterator it(parent, ec), end; !ec && it != end; it.increment(ec)) {
        const std::wstring name = it->path().filename().wstring();
        if (name.rfind(prefix, 0) == 0) return true;
    }
    return static_cast<bool>(ec);
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::wcerr << L"Usage: sbxstate_memory_tests <SbxStateTestT1.exe>\n";
        return 2;
    }

    const fs::path root = fs::temp_directory_path() /
        (L"sbxstate-memory-tests-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    std::error_code ec;
    fs::create_directories(root, ec);
    Check(!ec, "create temporary test directory");
    if (ec) return 1;

    const fs::path held_handle_path = root / L"held-handle.txt";
    {
        std::ofstream held_fixture(held_handle_path, std::ios::binary);
        held_fixture << "0123456789abcdef";
    }
    std::wstring command = L"\"" + fs::path(argv[1]).wstring() + L"\" --memory-marker --exit-on-file \"" +
        (root / L"exit.now").wstring() + L"\" --hold-handle \"" + held_handle_path.wstring() + L"\"";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    const BOOL launched = CreateProcessW(argv[1], mutable_command.data(), nullptr, nullptr, FALSE,
                                         CREATE_NO_WINDOW, nullptr, root.c_str(), &startup, &child);
    Check(launched != FALSE, "launch T1 child process");
    if (!launched) {
        fs::remove_all(root, ec);
        return 1;
    }

    Sleep(700);
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION |
                                     PROCESS_VM_READ | PROCESS_SUSPEND_RESUME | PROCESS_DUP_HANDLE,
                                 FALSE, child.dwProcessId);
    Check(process != nullptr, "open child with query/read/suspend/duplicate-handle rights");
    if (process != nullptr) {
        const fs::path snapshot_path = root / L"capture";
        if (IsUnsupportedWow64Capture()) {
            const auto capture = sbxstate::CaptureProcessMemorySnapshot(process, snapshot_path.u8string());
            Check(!capture.ok && capture.error.code == sbxstate::ErrorCode::InvalidArgument,
                  "refuse WoW64 capture when native PEB/TEB cannot be excluded");
            Check(!fs::exists(snapshot_path), "WoW64 refusal creates no memory snapshot");
        } else {
            const auto capture = sbxstate::CaptureProcessMemorySnapshot(process, snapshot_path.u8string());
            Check(capture.ok, capture.ok ? "capture private memory and writable image pages" : capture.error.message.c_str());
            if (capture.ok) {
                Check(capture.value.private_regions > 0, "capture reports private committed regions");
                Check(capture.value.writable_image_regions > 0 && capture.value.writable_image_bytes > 0,
                      "capture reports writable image payload regions");
                Check(capture.value.mapped_regions > 0 && capture.value.mapped_bytes > 0,
                      "capture reports mapped-memory payload regions");
                Check(capture.value.bytes_saved > 0, "capture writes readable memory bytes");
                Check(capture.value.thread_contexts_saved && capture.value.thread_count > 0,
                      "capture reports saved suspended-thread contexts");
                Check(capture.value.modules_saved && capture.value.module_count > 0,
                      "capture reports a saved loaded-module inventory");
                Check(capture.value.handles_saved && capture.value.handle_count > 0,
                      "capture reports a saved process handle inventory");
                Check(!capture.value.restore_ready, "capture is explicitly not restore-ready");
                Check(fs::exists(snapshot_path / L"regions.json"), "capture publishes regions.json");
                Check(fs::exists(snapshot_path / L"regions" / L"region-000000.bin"), "capture publishes region data");
                const fs::path context_blob = snapshot_path / L"threads" /
                    (L"thread-" + std::to_wstring(child.dwThreadId) + L".bin");
                Check(fs::exists(snapshot_path / L"threads.json") && fs::exists(context_blob) &&
                          fs::file_size(context_blob, ec) > 0,
                      "capture publishes the target thread's binary CONTEXT record");
                Check(fs::exists(snapshot_path / L"modules.json"),
                      "capture publishes a separate loaded-module inventory");
                Check(fs::exists(snapshot_path / L"handles.json"),
                      "capture publishes handles.json");
                bool marker_found = false;
                bool image_marker_found = false;
                bool mapped_marker_found = false;
                const std::string marker = "SBXSTATE_MEMORY_CAPTURE_TEST_MARKER_7F3A92C1";
                const std::string image_marker = "SBXSTATE_IMAGE_CAPTURE_TEST_MARKER_5C8D14E2";
                const std::string mapped_marker = "SBXSTATE_MAPPED_CAPTURE_TEST_MARKER_8A6D3F10";
                std::error_code scan_error;
                for (fs::recursive_directory_iterator it(snapshot_path / L"regions", scan_error), end;
                     !scan_error && it != end; it.increment(scan_error)) {
                    if (!it->is_regular_file(scan_error) || scan_error) continue;
                    const std::string bytes = ReadText(it->path());
                    if (bytes.find(marker) != std::string::npos) marker_found = true;
                    if (bytes.find(image_marker) != std::string::npos) image_marker_found = true;
                    if (bytes.find(mapped_marker) != std::string::npos) mapped_marker_found = true;
                }
                Check(marker_found, "snapshot contains the T1 private-memory marker bytes");
                Check(image_marker_found, "snapshot contains the T1 writable image-data marker bytes");
                Check(mapped_marker_found, "snapshot contains the T1 pagefile-backed mapped-memory marker bytes");
                const std::string metadata = ReadText(snapshot_path / L"regions.json");
                Check(metadata.find("\"format\":\"sbxstate-memory-capture\"") != std::string::npos,
                      "metadata identifies memory capture format");
                Check(metadata.find("\"format_version\":5") != std::string::npos,
                      "metadata uses the sparse/thread/module capture schema version");
                Check(metadata.find("\"restore_ready\":false") != std::string::npos,
                      "metadata forbids restore use");
                Check(metadata.find("\"thread_contexts_saved\":true") != std::string::npos &&
                          metadata.find("\"modules_saved\":true") != std::string::npos &&
                          metadata.find("\"handles_saved\":true") != std::string::npos,
                      "metadata records saved thread contexts, module inventory, and handles");
                Check(metadata.find("\"capture_policy\":\"capture_committed_private_bytes\"") != std::string::npos,
                      "metadata marks committed private regions for byte capture");
                Check(metadata.find("\"type\":\"MEM_IMAGE\"") != std::string::npos &&
                          metadata.find("\"capture_policy\":\"record_image_layout_only\"") != std::string::npos,
                      "metadata records image regions without claiming their bytes were captured");
                Check(metadata.find("\"capture_policy\":\"capture_writable_image_bytes\"") != std::string::npos,
                      "metadata identifies writable image regions whose bytes were captured");
                const auto image_path = metadata.find("\"image_path\":\"");
                Check(image_path != std::string::npos &&
                          metadata.find("SbxStateTestT1.exe", image_path) != std::string::npos,
                      "image metadata includes the test target's module path");
                Check(image_path != std::string::npos &&
                          HasJsonNumberAfter(metadata, "\"image_timestamp\":", image_path) &&
                          HasJsonNumberAfter(metadata, "\"size_of_image\":", image_path),
                      "image metadata includes a numeric PE timestamp and SizeOfImage");
                const std::string thread_metadata = ReadText(snapshot_path / L"threads.json");
                Check(thread_metadata.find("\"format\":\"sbxstate-thread-contexts\"") != std::string::npos &&
                          thread_metadata.find("\"xstate_saved\":false") != std::string::npos &&
                          thread_metadata.find("thread-" + std::to_string(child.dwThreadId) + ".bin") != std::string::npos,
                      "threads.json identifies native CONTEXT blobs and omitted XSTATE");
                const std::string module_metadata = ReadText(snapshot_path / L"modules.json");
                Check(module_metadata.find("\"format\":\"sbxstate-loaded-modules\"") != std::string::npos &&
                          module_metadata.find("SbxStateTestT1.exe") != std::string::npos &&
                          module_metadata.find("\"size_of_image\":") != std::string::npos,
                      "modules.json records the complete loaded-image inventory");
                const std::string handles_metadata = ReadText(snapshot_path / L"handles.json");
                Check(handles_metadata.find("\"format\":\"sbxstate-process-handles\"") != std::string::npos &&
                          handles_metadata.find("\"object_type\":\"File\"") != std::string::npos,
                      "handles.json records object types from the suspended process");
                Check(handles_metadata.find("held-handle.txt") != std::string::npos &&
                          handles_metadata.find("\"file_position\":7") != std::string::npos,
                      "handles.json records the held file name and byte position");
                Check(metadata.find("\"state\":\"MEM_RESERVE\"") != std::string::npos &&
                          metadata.find("\"capture_policy\":\"record_private_reservation_only\"") != std::string::npos,
                      "metadata records the reserved private test region without bytes");
                Check(metadata.find("\"type\":\"MEM_MAPPED\"") != std::string::npos &&
                          metadata.find("\"capture_policy\":\"capture_mapped_bytes_sharing_not_preserved\"") != std::string::npos &&
                          metadata.find("\"sharing_preserved\":false") != std::string::npos,
                      "metadata records mapped payload capture and warns that section sharing is not preserved");
                SYSTEM_INFO page_info{};
                GetSystemInfo(&page_info);
                const std::string unreadable_page_range =
                    "\"unreadable_ranges\":[{\"offset\":0,\"size\":" +
                    std::to_string(page_info.dwPageSize) + "}]";
                Check(metadata.find(unreadable_page_range) != std::string::npos,
                      "metadata records exact unreadable page offset and size");
                const std::string zero_page_range =
                    "\"zero_ranges\":[{\"offset\":0,\"size\":" +
                    std::to_string(page_info.dwPageSize) + "}]";
                Check(metadata.find(zero_page_range) != std::string::npos,
                      "metadata records the dedicated fully readable zero page");
                Check(metadata.find("\"sparse_file\":true") != std::string::npos ||
                          metadata.find("\"sparse_file\":false") != std::string::npos,
                      "metadata records whether the filesystem supports sparse region files");
                const bool sparse_supported = metadata.find("\"sparse_file\":true") != std::string::npos;
                Check(sparse_supported ? capture.value.zero_bytes_omitted >= page_info.dwPageSize
                                       : capture.value.zero_bytes_omitted == 0,
                      "capture summary counts zero bytes omitted from sparse files");
                Check(HasAllZeroPageBlob(snapshot_path / L"regions", page_info.dwPageSize),
                      "sparse capture retains the zero page as a logical all-zero region blob");

                const fs::path box_source = root / L"memory-archive-box";
                fs::create_directory(box_source, ec);
                Check(!ec, "create box fixture for memory archive integration");
                Check(WriteText(box_source / L"fixture.txt", "memory archive integration fixture"),
                      "write box fixture for memory archive integration");
                sbxstate::PackOptions pack_options;
                pack_options.box_name = "MemoryCaptureTest";
                pack_options.app_name = "SbxStateTestT1";
                pack_options.target_json = "{\"executable\":\"SbxStateTestT1.exe\",\"arguments\":[],\"working_directory\":\"\",\"environment\":{}}";
                pack_options.memory_snapshot_directory = snapshot_path.u8string();
                const fs::path memory_archive = root / L"memory-roundtrip.sbxstate";
                const auto packed = sbxstate::PackDirectory(box_source.u8string(), memory_archive.u8string(), pack_options);
                Check(packed.ok, packed.ok ? "pack captured memory into .sbxstate" : packed.error.message.c_str());
                if (packed.ok) {
                    const auto verified = sbxstate::VerifyArchive(memory_archive.u8string());
                    Check(verified.ok, verified.ok ? "verify captured memory archive" : verified.error.message.c_str());
                    bool has_memory_metadata = false;
                    bool has_memory_regions = false;
                    bool has_thread_metadata = false;
                    bool has_thread_context = false;
                    bool has_module_metadata = false;
                    bool has_handle_metadata = false;
                    if (verified.ok) {
                        for (const auto& entry : verified.value.entries) {
                            if (entry.path == "memory/regions.json") has_memory_metadata = true;
                            if (entry.path.rfind("memory/regions/region-", 0) == 0) has_memory_regions = true;
                            if (entry.path == "memory/threads.json") has_thread_metadata = true;
                            if (entry.path == "memory/threads/thread-" + std::to_string(child.dwThreadId) + ".bin") has_thread_context = true;
                            if (entry.path == "memory/modules.json") has_module_metadata = true;
                            if (entry.path == "memory/handles.json") has_handle_metadata = true;
                        }
                    }
                    Check(has_memory_metadata && has_memory_regions && has_thread_metadata &&
                              has_thread_context && has_module_metadata && has_handle_metadata,
                          ".sbxstate manifest includes memory, thread, module, and handle metadata");

                    const fs::path restored_archive = root / L"memory-archive-restored";
                    const auto extracted = sbxstate::ExtractArchive(memory_archive.u8string(), restored_archive.u8string());
                    Check(extracted.ok, extracted.ok ? "extract captured memory archive" : extracted.error.message.c_str());
                    if (extracted.ok) {
                        const fs::path extracted_memory = restored_archive / L"memory";
                        const std::string extracted_metadata = ReadText(extracted_memory / L"regions.json");
                        Check(extracted_metadata.find("\"restore_ready\":false") != std::string::npos,
                              "archived memory metadata remains explicitly non-restorable");
                        const std::string archived_context = ReadText(extracted_memory / L"threads" /
                            (L"thread-" + std::to_wstring(child.dwThreadId) + L".bin"));
                        Check(archived_context == ReadText(context_blob),
                              ".sbxstate preserves the thread CONTEXT blob through extract");
                        Check(ReadText(extracted_memory / L"modules.json") == module_metadata,
                              ".sbxstate preserves modules.json through extract");
                        Check(ReadText(extracted_memory / L"handles.json") == handles_metadata,
                              ".sbxstate preserves handles.json through extract");
                        bool archived_marker_found = false;
                        bool archived_image_marker_found = false;
                        bool archived_mapped_marker_found = false;
                        std::error_code scan_error;
                        for (fs::recursive_directory_iterator it(extracted_memory / L"regions", scan_error), end;
                             !scan_error && it != end; it.increment(scan_error)) {
                            if (!it->is_regular_file(scan_error) || scan_error) continue;
                            const std::string bytes = ReadText(it->path());
                            if (bytes.find(marker) != std::string::npos) archived_marker_found = true;
                            if (bytes.find(image_marker) != std::string::npos) archived_image_marker_found = true;
                            if (bytes.find(mapped_marker) != std::string::npos) archived_mapped_marker_found = true;
                        }
                        Check(archived_marker_found,
                              ".sbxstate preserves captured process-memory marker through extract");
                        Check(archived_image_marker_found,
                              ".sbxstate preserves writable image-memory marker through extract");
                        Check(archived_mapped_marker_found,
                              ".sbxstate preserves mapped-memory marker through extract");
                        Check(HasAllZeroPageBlob(extracted_memory / L"regions", page_info.dwPageSize),
                              ".sbxstate preserves logical zero-page bytes through extract");
                    }
                }
            }

            sbxstate::MemorySnapshotOptions handle_limit{};
            handle_limit.max_handles = 1;
            const fs::path handle_limited_path = root / L"handle-limited-capture";
            const auto handle_limited = sbxstate::CaptureProcessMemorySnapshot(
                process, handle_limited_path.u8string(), handle_limit);
            Check(!handle_limited.ok && handle_limited.error.code == sbxstate::ErrorCode::LimitExceeded,
                  "fail closed when process handle count exceeds its configured limit");
            Check(!fs::exists(handle_limited_path), "handle-limit failure publishes no snapshot");

            sbxstate::MemorySnapshotOptions tiny_limit{};
            tiny_limit.max_captured_bytes = 1;
            const fs::path limited_path = root / L"limited-capture";
            const auto limited = sbxstate::CaptureProcessMemorySnapshot(process, limited_path.u8string(), tiny_limit);
            Check(!limited.ok && limited.error.code == sbxstate::ErrorCode::LimitExceeded,
                  "fail closed when committed-private size exceeds configured limit");
            Check(!fs::exists(limited_path) && !HasPrefixEntry(root, L"limited-capture.sbxstate-tmp-"),
                  "remove staging output after size-limit failure");

            sbxstate::MemorySnapshotOptions scan_limit{};
            scan_limit.max_regions_scanned = 1;
            const fs::path scan_limited_path = root / L"scan-limited-capture";
            const auto scan_limited = sbxstate::CaptureProcessMemorySnapshot(process, scan_limited_path.u8string(), scan_limit);
            Check(!scan_limited.ok && scan_limited.error.code == sbxstate::ErrorCode::LimitExceeded,
                  "fail closed when total address-space scan limit is exceeded");
            Check(!fs::exists(scan_limited_path) && !HasPrefixEntry(root, L"scan-limited-capture.sbxstate-tmp-"),
                  "remove staging output after scan-limit failure");

            const fs::path existing_path = root / L"existing-capture";
            fs::create_directory(existing_path, ec);
            Check(!ec, "create pre-existing destination fixture");
            {
                std::ofstream sentinel(existing_path / L"sentinel.txt", std::ios::binary);
                sentinel << "preserve";
            }
            const auto refused = sbxstate::CaptureProcessMemorySnapshot(process, existing_path.u8string());
            Check(!refused.ok && refused.error.code == sbxstate::ErrorCode::DestinationExists,
                  "refuse a pre-existing memory destination");
            Check(ReadText(existing_path / L"sentinel.txt") == "preserve",
                  "preserve existing memory destination contents");
        }
        CloseHandle(process);
    }

    // Request a graceful exit only after all capture calls have had a chance to resume it.
    {
        std::ofstream stop_file(root / L"exit.now", std::ios::binary);
        stop_file << "stop";
        Check(static_cast<bool>(stop_file), "request normal child-process exit");
    }
    const DWORD wait = WaitForSingleObject(child.hProcess, 10000);
    Check(wait == WAIT_OBJECT_0, "captured process resumes and exits normally");
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(child.hProcess, 1);
        WaitForSingleObject(child.hProcess, 5000);
    }
    DWORD exit_code = 1;
    if (GetExitCodeProcess(child.hProcess, &exit_code)) Check(exit_code == 0, "captured child exits with success");
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);

    // The API must reject a snapshot directory that already exists without replacing it.
    HANDLE self = GetCurrentProcess();
    const auto self_capture = sbxstate::CaptureProcessMemorySnapshot(self, (root / L"self-capture").u8string());
    Check(!self_capture.ok && self_capture.error.code == sbxstate::ErrorCode::InvalidArgument,
          "reject capturing the agent itself");
    Check(!fs::exists(root / L"self-capture"), "self-capture rejection creates no output");

    fs::remove_all(root, ec);
    if (failures == 0) std::cout << "All memory snapshot tests passed.\n";
    return failures == 0 ? 0 : 1;
}

#else
int main() { return 0; }
#endif
