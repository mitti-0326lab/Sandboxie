#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct ModuleBase {
    std::string name;
    std::uint64_t base{0};

    bool operator==(const ModuleBase& other) const noexcept {
        return name == other.name && base == other.base;
    }
};

struct AddressSet {
    std::array<std::uint64_t, 9> values{};
    std::vector<ModuleBase> modules;

    bool operator==(const AddressSet& other) const noexcept {
        return values == other.values && modules == other.modules;
    }
};

struct RetryResult {
    bool matched{false};
    unsigned attempts{0};
};

std::wstring QuoteArgument(const std::wstring& value) {
    std::wstring quoted = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t character : value) {
        if (character == L'\\') {
            ++backslashes;
        } else if (character == L'\"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(character);
            backslashes = 0;
        } else {
            quoted.append(backslashes, L'\\');
            quoted.push_back(character);
            backslashes = 0;
        }
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

bool IsHexDigit(char character) {
    return (character >= '0' && character <= '9') ||
           (character >= 'a' && character <= 'f') ||
           (character >= 'A' && character <= 'F');
}

bool ParseHexAddress(const std::string& text, std::uint64_t& value) {
    if (text.empty() || text.size() > sizeof(std::uint64_t) * 2 ||
        !std::all_of(text.begin(), text.end(), IsHexDigit)) return false;
    try {
        std::size_t consumed = 0;
        const unsigned long long parsed = std::stoull(text, &consumed, 16);
        if (consumed != text.size()) return false;
        value = static_cast<std::uint64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

bool ReadAddressSet(const fs::path& path, AddressSet& result) {
    std::ifstream input(path, std::ios::binary);
    std::string line;
    if (!input || !std::getline(input, line)) return false;
    std::istringstream fields(line);
    for (std::size_t i = 0; i < result.values.size(); ++i) {
        std::string value;
        if (!std::getline(fields, value, '\t') || !ParseHexAddress(value, result.values[i])) return false;
    }
    std::string extra;
    if (std::getline(fields, extra, '\t')) return false;
    while (std::getline(input, line)) {
        const std::size_t separator = line.find('\t');
        if (line.size() > 2048 || separator == std::string::npos || separator == 0 ||
            line.find('\t', separator + 1) != std::string::npos || separator + 1 == line.size())
            return false;
        ModuleBase module;
        module.name = line.substr(0, separator);
        if (!ParseHexAddress(line.substr(separator + 1), module.base) || module.base == 0) return false;
        if (std::find(result.modules.begin(), result.modules.end(), module) != result.modules.end()) return false;
        result.modules.push_back(std::move(module));
    }
    std::sort(result.modules.begin(), result.modules.end(), [](const ModuleBase& left, const ModuleBase& right) {
        return left.name == right.name ? left.base < right.base : left.name < right.name;
    });
    return input.eof() && !input.bad() && result.modules.size() >= 4;
}

bool RunOnce(const fs::path& executable, unsigned launch_id, AddressSet& result, std::wstring& error) {
    std::error_code ec;
    const fs::path temporary = fs::temp_directory_path(ec);
    if (ec) {
        error = L"Could not find the temporary directory.";
        return false;
    }
    const fs::path report = temporary /
        (L"sbxstate-layout-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
         std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(launch_id) + L".txt");
    fs::remove(report, ec);

    std::wstring command_line = QuoteArgument(executable.native()) + L" --spike-report " + QuoteArgument(report.native());
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const std::wstring working_directory = executable.parent_path().native();
    if (!CreateProcessW(executable.c_str(), command_line.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr,
                        working_directory.empty() ? nullptr : working_directory.c_str(),
                        &startup, &process)) {
        error = L"CreateProcessW failed with Win32 error " + std::to_wstring(GetLastError()) + L".";
        return false;
    }

    bool success = false;
    const DWORD resumed = ResumeThread(process.hThread);
    if (resumed == static_cast<DWORD>(-1)) {
        error = L"ResumeThread failed with Win32 error " + std::to_wstring(GetLastError()) + L".";
    } else {
        const ULONGLONG deadline = GetTickCount64() + 15000;
        while (GetTickCount64() < deadline) {
            if (ReadAddressSet(report, result)) {
                success = true;
                break;
            }
            if (WaitForSingleObject(process.hProcess, 0) == WAIT_OBJECT_0) {
                error = L"The probe process exited before writing a complete report.";
                break;
            }
            Sleep(20);
        }
        if (!success && error.empty()) error = L"Timed out waiting for the process-layout report.";
    }

    if (WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) TerminateProcess(process.hProcess, 0);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    fs::remove(report, ec);
    return success;
}

bool RunScenario(const fs::path& executable, unsigned runs, std::vector<AddressSet>& samples,
                 const std::wstring& name) {
    samples.clear();
    samples.reserve(runs);
    for (unsigned i = 0; i < runs; ++i) {
        AddressSet sample{};
        std::wstring error;
        if (!RunOnce(executable, i + 1, sample, error)) {
            std::wcerr << name << L" launch " << (i + 1) << L" failed: " << error << L'\n';
            return false;
        }
        samples.push_back(sample);
    }
    return true;
}

bool RunRetries(const fs::path& executable, const AddressSet& reference, unsigned trials,
                unsigned retry_limit, std::vector<RetryResult>& results) {
    results.clear();
    results.reserve(trials);
    unsigned launch_id = 100000;
    for (unsigned trial = 0; trial < trials; ++trial) {
        RetryResult result{};
        for (unsigned attempt = 1; attempt <= retry_limit; ++attempt) {
            AddressSet sample{};
            std::wstring error;
            if (!RunOnce(executable, launch_id++, sample, error)) {
                std::wcerr << L"retry trial " << (trial + 1) << L" failed: " << error << L'\n';
                return false;
            }
            result.attempts = attempt;
            if (sample == reference) {
                result.matched = true;
                break;
            }
        }
        results.push_back(result);
    }
    return true;
}

std::string Hex(std::uint64_t value) {
    std::ostringstream output;
    output << "0x" << std::hex << value;
    return output.str();
}

void WriteSample(std::ostream& output, const AddressSet& sample) {
    static constexpr std::array<const char*, 9> names{{
        "image_base", "ntdll_base", "kernel32_base", "user32_base", "peb",
        "main_thread_teb", "stack_base", "stack_limit", "process_heap"
    }};
    output << '{';
    for (std::size_t i = 0; i < sample.values.size(); ++i) {
        if (i != 0) output << ',';
        output << '\"' << names[i] << "\":\"" << Hex(sample.values[i]) << '\"';
    }
    output << ",\"modules\":[";
    for (std::size_t i = 0; i < sample.modules.size(); ++i) {
        if (i != 0) output << ',';
        output << "{\"name\":\"" << sample.modules[i].name
               << "\",\"base\":\"" << Hex(sample.modules[i].base) << "\"}";
    }
    output << "]}";
}

unsigned CountMatches(const std::vector<AddressSet>& samples, const AddressSet& reference) {
    unsigned matches = 0;
    for (const auto& sample : samples) if (sample == reference) ++matches;
    return matches;
}

void WriteScenario(std::ostream& output, const std::vector<AddressSet>& samples) {
    const unsigned matches = samples.empty() ? 0 : CountMatches(samples, samples.front());
    const double rate = samples.empty() ? 0.0 : (100.0 * static_cast<double>(matches) / static_cast<double>(samples.size()));
    output << "{\"samples\":[";
    for (std::size_t i = 0; i < samples.size(); ++i) {
        if (i != 0) output << ',';
        WriteSample(output, samples[i]);
    }
    output << "],\"matching_first_sample\":" << matches
           << ",\"match_rate_percent\":" << std::fixed << std::setprecision(2) << rate << '}';
}

bool WriteJsonReport(const fs::path& output_path, unsigned runs, unsigned retry_limit,
                     const std::vector<AddressSet>& normal, const std::vector<AddressSet>* fixed,
                     const std::vector<RetryResult>& retries) {
    fs::path temporary = output_path;
    temporary += L".tmp";
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) return false;
#if defined(_WIN64)
    constexpr const char* architecture = "x64";
#else
    constexpr const char* architecture = "x86";
#endif
    output << "{\"format\":\"sbxstate-aslr-spike\",\"format_version\":2,\"architecture\":\""
           << architecture << "\",\"runs\":" << runs << ",\"normal\":";
    WriteScenario(output, normal);
    if (fixed != nullptr) {
        output << ",\"dynamicbase_disabled_build\":";
        WriteScenario(output, *fixed);
    }
    unsigned matches = 0;
    for (const auto& retry : retries) if (retry.matched) ++matches;
    const double rate = retries.empty() ? 0.0 : (100.0 * static_cast<double>(matches) / static_cast<double>(retries.size()));
    output << ",\"retry_against_first_normal_layout\":{\"retry_limit\":" << retry_limit << ",\"trials\":[";
    for (std::size_t i = 0; i < retries.size(); ++i) {
        if (i != 0) output << ',';
        output << "{\"matched\":" << (retries[i].matched ? "true" : "false")
               << ",\"attempts\":" << retries[i].attempts << '}';
    }
    output << "],\"matching_trials\":" << matches << ",\"match_rate_percent\":"
           << std::fixed << std::setprecision(2) << rate << "}}\n";
    output.flush();
    if (!output) return false;
    output.close();
    return MoveFileExW(temporary.c_str(), output_path.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

void PrintUsage() {
    std::wcerr << L"Usage: SbxStateAslrSpike <normal-target.exe> <report.json> [--runs N] [--retry-limit N] [--fixed-target noaslr-target.exe]\n"
                  L"The tool launches only the supplied test targets, initially suspended, then resumes them to collect their layout report.\n";
}

bool TargetMatchesToolArchitecture(const fs::path& executable) {
    DWORD binary_type = 0;
    if (!GetBinaryTypeW(executable.c_str(), &binary_type)) return false;
#if defined(_WIN64)
    return binary_type == SCS_64BIT_BINARY;
#else
    return binary_type == SCS_32BIT_BINARY;
#endif
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        PrintUsage();
        return 2;
    }
    const fs::path normal_target(argv[1]);
    const fs::path report_path(argv[2]);
    fs::path fixed_target;
    unsigned runs = 20;
    unsigned retry_limit = 10;
    for (int i = 3; i < argc; ++i) {
        const std::wstring argument = argv[i];
        if (argument == L"--fixed-target" && i + 1 < argc) fixed_target = argv[++i];
        else if ((argument == L"--runs" || argument == L"--retry-limit") && i + 1 < argc) {
            try {
                const std::wstring number = argv[++i];
                if (number.empty() || std::any_of(number.begin(), number.end(),
                    [](wchar_t character) { return character < L'0' || character > L'9'; })) {
                    throw std::invalid_argument("not an unsigned decimal integer");
                }
                const unsigned long parsed = std::stoul(number);
                if (parsed == 0 || parsed > 1000) throw std::out_of_range("range");
                if (argument == L"--runs") runs = static_cast<unsigned>(parsed);
                else retry_limit = static_cast<unsigned>(parsed);
            } catch (...) {
                std::wcerr << L"Invalid positive integer for " << argument << L".\n";
                return 2;
            }
        } else {
            PrintUsage();
            return 2;
        }
    }
    if (!fs::is_regular_file(normal_target) || (!fixed_target.empty() && !fs::is_regular_file(fixed_target))) {
        std::wcerr << L"A target executable does not exist.\n";
        return 2;
    }
    if (!TargetMatchesToolArchitecture(normal_target) ||
        (!fixed_target.empty() && !TargetMatchesToolArchitecture(fixed_target))) {
        std::wcerr << L"The spike tool and every target executable must have the same x86/x64 architecture.\n";
        return 2;
    }

    std::vector<AddressSet> normal;
    if (!RunScenario(normal_target, runs, normal, L"normal")) return 1;
    std::vector<AddressSet> fixed;
    const std::vector<AddressSet>* fixed_ptr = nullptr;
    if (!fixed_target.empty()) {
        if (!RunScenario(fixed_target, runs, fixed, L"DYNAMICBASE-disabled")) return 1;
        fixed_ptr = &fixed;
    }
    std::vector<RetryResult> retries;
    if (!RunRetries(normal_target, normal.front(), runs, retry_limit, retries)) return 1;
    if (!WriteJsonReport(report_path, runs, retry_limit, normal, fixed_ptr, retries)) {
        std::wcerr << L"Could not atomically write the JSON report (Win32 error " << GetLastError() << L").\n";
        return 1;
    }

    const unsigned normal_matches = CountMatches(normal, normal.front());
    const unsigned retry_matches = static_cast<unsigned>(std::count_if(retries.begin(), retries.end(), [](const RetryResult& r) { return r.matched; }));
    std::wcout << L"normal exact-layout matches: " << normal_matches << L"/" << runs << L'\n'
               << L"retry matches within " << retry_limit << L" attempts: " << retry_matches << L"/" << runs << L'\n';
    if (fixed_ptr != nullptr) {
        std::wcout << L"DYNAMICBASE-disabled exact-layout matches: "
                   << CountMatches(fixed, fixed.front()) << L"/" << runs << L'\n';
    }
    std::wcout << L"JSON report: " << report_path.native() << L'\n';
    return 0;
}
