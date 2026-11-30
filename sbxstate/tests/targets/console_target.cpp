#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

extern "C" {
__declspec(dllexport) volatile char g_sbxstate_image_marker[] =
    "SBXSTATE_IMAGE_CAPTURE_TEST_MARKER_5C8D14E2";
}

namespace {

struct ProcessBasicInfoCompat {
    PVOID reserved1{};
    PVOID peb_base_address{};
    PVOID reserved2[2]{};
    ULONG_PTR process_id{};
    PVOID reserved3{};
};

using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

bool WriteLayoutReport(const std::wstring& output_path) {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const HMODULE user32 = LoadLibraryW(L"user32.dll");
    const auto query = reinterpret_cast<NtQueryInformationProcessFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (query == nullptr || user32 == nullptr) return false;

    ProcessBasicInfoCompat basic{};
    ULONG returned = 0;
    const LONG status = query(GetCurrentProcess(), 0, &basic,
                              static_cast<ULONG>(sizeof(basic)), &returned);
    if (status < 0 || basic.peb_base_address == nullptr) return false;

    const auto* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
    const auto image = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    const auto peb = reinterpret_cast<std::uintptr_t>(basic.peb_base_address);
    const auto teb = reinterpret_cast<std::uintptr_t>(NtCurrentTeb());
    const auto stack_base = reinterpret_cast<std::uintptr_t>(tib->StackBase);
    const auto stack_limit = reinterpret_cast<std::uintptr_t>(tib->StackLimit);
    const auto heap = reinterpret_cast<std::uintptr_t>(GetProcessHeap());

    HANDLE module_snapshot = INVALID_HANDLE_VALUE;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        module_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
        if (module_snapshot != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_BAD_LENGTH || attempt + 1 == 8) return false;
        Sleep(10);
    }
    if (module_snapshot == INVALID_HANDLE_VALUE) return false;
    std::vector<std::pair<std::string, std::uint64_t>> modules;
    MODULEENTRY32W module{};
    module.dwSize = sizeof(module);
    BOOL has_module = Module32FirstW(module_snapshot, &module);
    if (!has_module) {
        CloseHandle(module_snapshot);
        return false;
    }
    do {
        const int utf8_size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, module.szModule,
                                                   -1, nullptr, 0, nullptr, nullptr);
        if (utf8_size <= 1) {
            CloseHandle(module_snapshot);
            return false;
        }
        std::string name(static_cast<std::size_t>(utf8_size), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, module.szModule, -1,
                                name.data(), utf8_size, nullptr, nullptr) != utf8_size) {
            CloseHandle(module_snapshot);
            return false;
        }
        name.pop_back();
        modules.emplace_back(std::move(name),
                             static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(module.modBaseAddr)));
        module.dwSize = sizeof(module);
        has_module = Module32NextW(module_snapshot, &module);
    } while (has_module);
    const DWORD module_error = GetLastError();
    CloseHandle(module_snapshot);
    if (module_error != ERROR_NO_MORE_FILES) return false;
    std::sort(modules.begin(), modules.end(), [](const auto& left, const auto& right) {
        return left.first == right.first ? left.second < right.second : left.first < right.first;
    });
    if (modules.size() < 4) return false;

    std::ofstream output(std::filesystem::path(output_path), std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output << std::hex << image << '\t'
           << reinterpret_cast<std::uintptr_t>(ntdll) << '\t'
           << reinterpret_cast<std::uintptr_t>(kernel32) << '\t'
           << reinterpret_cast<std::uintptr_t>(user32) << '\t'
           << peb << '\t' << teb << '\t' << stack_base << '\t' << stack_limit << '\t' << heap << '\n';
    for (const auto& loaded : modules) output << loaded.first << '\t' << std::hex << loaded.second << '\n';
    output.flush();
    return static_cast<bool>(output);
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring report_path;
    std::wstring append_path;
    std::wstring exit_file;
    std::wstring held_handle_path;
    unsigned long seconds = 0;
    bool allocate_memory_marker = false;
    for (int i = 1; i < argc; ++i) {
        const std::wstring argument = argv[i];
        if ((argument == L"--spike-report" || argument == L"--file" || argument == L"--seconds" ||
             argument == L"--exit-on-file" || argument == L"--hold-handle") && i + 1 < argc) {
            const std::wstring value = argv[++i];
            if (argument == L"--spike-report") report_path = value;
            else if (argument == L"--file") append_path = value;
            else if (argument == L"--exit-on-file") exit_file = value;
            else if (argument == L"--hold-handle") held_handle_path = value;
            else {
                try {
                    if (value.empty() || std::any_of(value.begin(), value.end(),
                        [](wchar_t character) { return character < L'0' || character > L'9'; })) {
                        throw std::invalid_argument("not an unsigned decimal integer");
                    }
                    seconds = std::stoul(value);
                }
                catch (...) { std::wcerr << L"Invalid --seconds value.\n"; return 2; }
            }
        } else if (argument == L"--memory-marker") {
            allocate_memory_marker = true;
        } else {
            std::wcerr << L"Usage: SbxStateTestT1|T2 [--spike-report FILE] [--file FILE] [--seconds N] [--memory-marker] [--exit-on-file PATH] [--hold-handle PATH]\n";
            return 2;
        }
    }

    if (!report_path.empty()) {
        if (!WriteLayoutReport(report_path)) {
            std::wcerr << L"Could not write the process-layout report.\n";
            return 1;
        }
        return 0;
    }

    std::ofstream output;
#ifdef SBXSTATE_TEST_T2
    if (append_path.empty()) {
        std::wcerr << L"T2 requires --file PATH so its append position can be inspected.\n";
        return 2;
    }
    output.open(std::filesystem::path(append_path), std::ios::binary | std::ios::app);
    if (!output) {
        std::wcerr << L"Could not open the append file.\n";
        return 1;
    }
#else
    (void)append_path;
#endif

    HANDLE held_handle = INVALID_HANDLE_VALUE;
    if (!held_handle_path.empty()) {
        held_handle = CreateFileW(held_handle_path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        LARGE_INTEGER position{};
        position.QuadPart = 7;
        if (held_handle == INVALID_HANDLE_VALUE || !SetFilePointerEx(held_handle, position, nullptr, FILE_BEGIN)) {
            if (held_handle != INVALID_HANDLE_VALUE) CloseHandle(held_handle);
            std::wcerr << L"Could not open or position the held-handle fixture.\n";
            return 1;
        }
    }

    void* marker_allocation = nullptr;
    void* unreadable_allocation = nullptr;
    void* reserved_allocation = nullptr;
    void* zero_allocation = nullptr;
    HANDLE mapped_section = nullptr;
    void* mapped_allocation = nullptr;
    if (allocate_memory_marker) {
        marker_allocation = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (marker_allocation == nullptr) {
            std::wcerr << L"Could not allocate the memory capture test marker.\n";
            return 1;
        }
        unreadable_allocation = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (unreadable_allocation == nullptr) {
            std::wcerr << L"Could not allocate the unreadable memory capture test page.\n";
            VirtualFree(marker_allocation, 0, MEM_RELEASE);
            return 1;
        }
        reserved_allocation = VirtualAlloc(nullptr, 4096, MEM_RESERVE, PAGE_NOACCESS);
        if (reserved_allocation == nullptr) {
            std::wcerr << L"Could not reserve the memory capture test region.\n";
            VirtualFree(unreadable_allocation, 0, MEM_RELEASE);
            VirtualFree(marker_allocation, 0, MEM_RELEASE);
            return 1;
        }
        mapped_section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                            0, 4096, nullptr);
        if (mapped_section == nullptr) {
            std::wcerr << L"Could not create the memory capture mapped section.\n";
            VirtualFree(reserved_allocation, 0, MEM_RELEASE);
            VirtualFree(unreadable_allocation, 0, MEM_RELEASE);
            VirtualFree(marker_allocation, 0, MEM_RELEASE);
            return 1;
        }
        mapped_allocation = MapViewOfFile(mapped_section, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        if (mapped_allocation == nullptr) {
            std::wcerr << L"Could not map the memory capture test section.\n";
            CloseHandle(mapped_section);
            VirtualFree(reserved_allocation, 0, MEM_RELEASE);
            VirtualFree(unreadable_allocation, 0, MEM_RELEASE);
            VirtualFree(marker_allocation, 0, MEM_RELEASE);
            return 1;
        }
        zero_allocation = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (zero_allocation == nullptr) {
            std::wcerr << L"Could not allocate the zero-page capture fixture.\n";
            UnmapViewOfFile(mapped_allocation);
            CloseHandle(mapped_section);
            VirtualFree(reserved_allocation, 0, MEM_RELEASE);
            VirtualFree(unreadable_allocation, 0, MEM_RELEASE);
            VirtualFree(marker_allocation, 0, MEM_RELEASE);
            return 1;
        }
        constexpr char marker[] = "SBXSTATE_MEMORY_CAPTURE_TEST_MARKER_7F3A92C1";
        auto* marker_bytes = static_cast<volatile char*>(marker_allocation);
        for (std::size_t i = 0; i < sizeof(marker); ++i) marker_bytes[i] = marker[i];
        constexpr char mapped_marker[] = "SBXSTATE_MAPPED_CAPTURE_TEST_MARKER_8A6D3F10";
        auto* mapped_bytes = static_cast<volatile char*>(mapped_allocation);
        for (std::size_t i = 0; i < sizeof(mapped_marker); ++i) mapped_bytes[i] = mapped_marker[i];
    }

    std::vector<std::uint64_t> heap_state;
    const auto started = std::chrono::steady_clock::now();
    std::uint64_t count = 0;
    while (seconds == 0 || count < seconds) {
        if (!exit_file.empty()) {
            std::error_code ec;
            if (std::filesystem::exists(std::filesystem::path(exit_file), ec) && !ec) break;
        }
        ++count;
        heap_state.push_back(count * 17U + 3U);
        const std::string line = "count=" + std::to_string(count) +
                                 " heap-items=" + std::to_string(heap_state.size());
        std::cout << line << '\n' << std::flush;
#ifdef SBXSTATE_TEST_T2
        output << line << '\n' << std::flush;
        if (!output) {
            std::wcerr << L"Append write failed.\n";
            return 1;
        }
#endif
        if (seconds != 0 && std::chrono::steady_clock::now() - started >= std::chrono::seconds(seconds)) break;
        Sleep(1000);
    }
    if (marker_allocation != nullptr) VirtualFree(marker_allocation, 0, MEM_RELEASE);
    if (unreadable_allocation != nullptr) VirtualFree(unreadable_allocation, 0, MEM_RELEASE);
    if (reserved_allocation != nullptr) VirtualFree(reserved_allocation, 0, MEM_RELEASE);
    if (zero_allocation != nullptr) VirtualFree(zero_allocation, 0, MEM_RELEASE);
    if (mapped_allocation != nullptr) UnmapViewOfFile(mapped_allocation);
    if (mapped_section != nullptr) CloseHandle(mapped_section);
    if (held_handle != INVALID_HANDLE_VALUE) CloseHandle(held_handle);
    return 0;
}
