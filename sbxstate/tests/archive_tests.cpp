#include "sbxstate/archive.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#if !defined(_WIN32) && defined(__unix__)
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <zstd.h>

namespace fs = std::filesystem;

namespace {
int failures = 0;

void Check(bool condition, const std::string& name) {
    if (condition) std::cout << "[PASS] " << name << '\n';
    else { std::cerr << "[FAIL] " << name << '\n'; ++failures; }
}

void PutU32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xff));
}
void PutU64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xff));
}

unsigned HexDigit(char c) {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
    return static_cast<unsigned>(c - 'A' + 10);
}

void AppendDigest(std::vector<std::uint8_t>& out, const std::string& hex) {
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((HexDigit(hex[i]) << 4) | HexDigit(hex[i + 1])));
    }
}

void AppendRecord(std::vector<std::uint8_t>& raw, std::uint8_t kind, const std::string& path,
                  const std::string& data, const std::string& digest) {
    raw.push_back(kind);
    PutU32(raw, static_cast<std::uint32_t>(path.size()));
    PutU64(raw, static_cast<std::uint64_t>(data.size()));
    AppendDigest(raw, digest);
    raw.insert(raw.end(), path.begin(), path.end());
    raw.insert(raw.end(), data.begin(), data.end());
}

bool WriteUnsupportedManifestVersionArchive(const fs::path& output) {
    const std::string empty_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const std::string manifest = "{\"format\":\"sbxstate\",\"format_version\":10,\"created_utc\":\"\",\"box_name\":\"\",\"app_name\":\"\",\"sandboxie_version\":\"\",\"boot_id\":\"\",\"os_build\":\"\",\"bitness\":\"\",\"entries\":[{\"path\":\"target.json\",\"type\":\"file\",\"size\":0,\"sha256\":\"" + empty_digest + "\"},{\"path\":\"box\",\"type\":\"directory\",\"size\":0,\"sha256\":\"" + empty_digest + "\"}]}";
    const std::string manifest_digest = "7fe88d3236655b29a55391e84e8ceb6647cb040aabb4ea4a8904dac64a2f5f8f";
    std::vector<std::uint8_t> raw{'S','B','X','S','T','A','T','E'};
    PutU32(raw, 1);
    AppendRecord(raw, 1, "manifest.json", manifest, manifest_digest);
    AppendRecord(raw, 1, "target.json", "", empty_digest);
    AppendRecord(raw, 2, "box", "", empty_digest);
    raw.push_back(0);
    std::vector<std::uint8_t> compressed(ZSTD_compressBound(raw.size()));
    const std::size_t size = ZSTD_compress(compressed.data(), compressed.size(), raw.data(), raw.size(), 1);
    if (ZSTD_isError(size)) return false;
    compressed.resize(size);
    std::ofstream file(output, std::ios::binary);
    if (!file) return false;
    file.write(reinterpret_cast<const char*>(compressed.data()), static_cast<std::streamsize>(compressed.size()));
    return static_cast<bool>(file);
}

bool WriteFileAncestorArchive(const fs::path& output) {
    const std::string empty_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const std::string x_digest = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
    const std::string y_digest = "a1fce4363854ff888cff4b8e7875d600c2682390412a8cf79b37d0b11148b0fa";
    const std::string manifest = "{\"format\":\"sbxstate\",\"format_version\":1,\"created_utc\":\"\",\"box_name\":\"\",\"app_name\":\"\",\"sandboxie_version\":\"\",\"boot_id\":\"\",\"os_build\":\"\",\"bitness\":\"\",\"entries\":[{\"path\":\"target.json\",\"type\":\"file\",\"size\":0,\"sha256\":\"" + empty_digest + "\"},{\"path\":\"box\",\"type\":\"directory\",\"size\":0,\"sha256\":\"" + empty_digest + "\"},{\"path\":\"box/a\",\"type\":\"file\",\"size\":1,\"sha256\":\"" + x_digest + "\"},{\"path\":\"box/a/b\",\"type\":\"file\",\"size\":1,\"sha256\":\"" + y_digest + "\"}]}";
    const std::string manifest_digest = "c5bd8697e920ea385c3ddfb7a5d571f543eea8dc60b1bcfbcf023c50e8104ad6";
    std::vector<std::uint8_t> raw{'S','B','X','S','T','A','T','E'};
    PutU32(raw, 1);
    AppendRecord(raw, 1, "manifest.json", manifest, manifest_digest);
    AppendRecord(raw, 1, "target.json", "", empty_digest);
    AppendRecord(raw, 2, "box", "", empty_digest);
    AppendRecord(raw, 1, "box/a", "x", x_digest);
    AppendRecord(raw, 1, "box/a/b", "y", y_digest);
    raw.push_back(0);
    std::vector<std::uint8_t> compressed(ZSTD_compressBound(raw.size()));
    const std::size_t size = ZSTD_compress(compressed.data(), compressed.size(), raw.data(), raw.size(), 1);
    if (ZSTD_isError(size)) return false;
    compressed.resize(size);
    std::ofstream file(output, std::ios::binary);
    if (!file) return false;
    file.write(reinterpret_cast<const char*>(compressed.data()), static_cast<std::streamsize>(compressed.size()));
    return static_cast<bool>(file);
}

bool WriteImplicitDirectoryArchive(const fs::path& output) {
    const std::string empty_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const std::string target = "{\"executable\":\"\",\"arguments\":[],\"working_directory\":\"\",\"environment\":{}}";
    const std::string target_digest = "29ff3e5271412b8f8dd789181d19e0dc0e19b02777f44820519e48707d83afff";
    const std::string x_digest = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
    const std::string manifest = "{\"format\":\"sbxstate\",\"format_version\":1,\"created_utc\":\"\",\"box_name\":\"\",\"app_name\":\"\",\"sandboxie_version\":\"\",\"boot_id\":\"\",\"os_build\":\"\",\"bitness\":\"\",\"entries\":[{\"path\":\"target.json\",\"type\":\"file\",\"size\":72,\"sha256\":\"" + target_digest + "\"},{\"path\":\"box\",\"type\":\"directory\",\"size\":0,\"sha256\":\"" + empty_digest + "\"},{\"path\":\"box/implicit/deep.txt\",\"type\":\"file\",\"size\":1,\"sha256\":\"" + x_digest + "\"}]}";
    const std::string manifest_digest = "d5d4101412a0965bc1696052f50009257f81cc1c041fdec8149ca19172d30486";
    std::vector<std::uint8_t> raw{'S','B','X','S','T','A','T','E'};
    PutU32(raw, 1);
    AppendRecord(raw, 1, "manifest.json", manifest, manifest_digest);
    AppendRecord(raw, 1, "target.json", target, target_digest);
    AppendRecord(raw, 2, "box", "", empty_digest);
    AppendRecord(raw, 1, "box/implicit/deep.txt", "x", x_digest);
    raw.push_back(0);
    std::vector<std::uint8_t> compressed(ZSTD_compressBound(raw.size()));
    const std::size_t size = ZSTD_compress(compressed.data(), compressed.size(), raw.data(), raw.size(), 1);
    if (ZSTD_isError(size)) return false;
    compressed.resize(size);
    std::ofstream file(output, std::ios::binary);
    if (!file) return false;
    file.write(reinterpret_cast<const char*>(compressed.data()), static_cast<std::streamsize>(compressed.size()));
    return static_cast<bool>(file);
}

bool WriteTraversalArchive(const fs::path& output) {
    std::vector<std::uint8_t> raw{'S','B','X','S','T','A','T','E'};
    PutU32(raw, 1);
    raw.push_back(2); // directory record
    const std::string unsafe = "../escape";
    PutU32(raw, static_cast<std::uint32_t>(unsafe.size()));
    PutU64(raw, 0);
    raw.insert(raw.end(), 32, 0);
    raw.insert(raw.end(), unsafe.begin(), unsafe.end());
    std::vector<std::uint8_t> compressed(ZSTD_compressBound(raw.size()));
    const std::size_t size = ZSTD_compress(compressed.data(), compressed.size(), raw.data(), raw.size(), 1);
    if (ZSTD_isError(size)) return false;
    compressed.resize(size);
    std::ofstream file(output, std::ios::binary);
    if (!file) return false;
    file.write(reinterpret_cast<const char*>(compressed.data()), static_cast<std::streamsize>(compressed.size()));
    return static_cast<bool>(file);
}

bool WriteInvalidTargetJsonArchive(const fs::path& output) {
    const std::string empty_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const std::string target = "{\"x\":}";
    const std::string target_digest = "dde93f1100e4f08c4ded6dfc33ab6ce1ac1c0c3a353f8195ae02b683f4746586";
    const std::string manifest = "{\"format\":\"sbxstate\",\"format_version\":1,\"created_utc\":\"\",\"box_name\":\"\",\"app_name\":\"\",\"sandboxie_version\":\"\",\"boot_id\":\"\",\"os_build\":\"\",\"bitness\":\"\",\"entries\":[{\"path\":\"target.json\",\"type\":\"file\",\"size\":6,\"sha256\":\"" + target_digest + "\"},{\"path\":\"box\",\"type\":\"directory\",\"size\":0,\"sha256\":\"" + empty_digest + "\"}]}";
    const std::string manifest_digest = "650c1e93fffa5630d0bce95cf6e1df1adda7e1a8e694bd22579a293ae394c2fc";
    std::vector<std::uint8_t> raw{'S','B','X','S','T','A','T','E'};
    PutU32(raw, 1);
    AppendRecord(raw, 1, "manifest.json", manifest, manifest_digest);
    AppendRecord(raw, 1, "target.json", target, target_digest);
    AppendRecord(raw, 2, "box", "", empty_digest);
    raw.push_back(0);
    std::vector<std::uint8_t> compressed(ZSTD_compressBound(raw.size()));
    const std::size_t size = ZSTD_compress(compressed.data(), compressed.size(), raw.data(), raw.size(), 1);
    if (ZSTD_isError(size)) return false;
    compressed.resize(size);
    std::ofstream file(output, std::ios::binary);
    if (!file) return false;
    file.write(reinterpret_cast<const char*>(compressed.data()), static_cast<std::streamsize>(compressed.size()));
    return static_cast<bool>(file);
}

bool WriteText(const fs::path& path, const std::string& content) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream file(path, std::ios::binary);
    if (!file) return false;
    file.write(content.data(), static_cast<std::streamsize>(content.size()));
    return static_cast<bool>(file);
}

std::string ReadText(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

// SBXSTATE: Check that failed archive operations do not leave staging paths behind.
bool HasPathWithPrefix(const fs::path& parent, const std::string& prefix) {
    std::error_code ec;
    for (fs::directory_iterator it(parent, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().string().rfind(prefix, 0) == 0) return true;
    }
    return static_cast<bool>(ec);
}

std::size_t CountPathsWithPrefix(const fs::path& parent, const std::string& prefix) {
    std::error_code ec;
    std::size_t count = 0;
    for (fs::directory_iterator it(parent, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().u8string().rfind(prefix, 0) == 0) ++count;
    }
    return ec ? 0 : count;
}

} // namespace

int main() {
    const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path root = fs::temp_directory_path() / ("sbxstate-tests-" + std::to_string(tick));
    const fs::path source = root / "source-box";
    const fs::path archives = root / "archives";
    std::error_code ec;
    fs::create_directories(source / "empty-dir", ec);
    fs::create_directories(source / "drive" / "C" / "Users" / "Test", ec);
    Check(!ec, "create test tree");
    Check(WriteText(source / "drive" / "C" / "Users" / "Test" / "state.txt", "hello\nworld\n"), "write fixture");
    Check(WriteText(source / "settings.ini", "[box]\nEnabled=y\n"), "write second fixture");
    Check(WriteText(source / fs::u8path("日本語.txt"), "nihongo"), "write Unicode filename fixture");
    fs::create_directories(archives, ec);

    const fs::path archive = archives / "roundtrip.sbxstate";
    sbxstate::PackOptions options;
    options.box_name = "TestBox";
    options.app_name = "TestApp";
    options.target_json = "{\"executable\":\"C:/Program Files/Test/test.exe\",\"arguments\":[],\"working_directory\":\"C:/Program Files/Test\",\"environment\":{}}";
    auto packed = sbxstate::PackDirectory(source.u8string(), archive.u8string(), options);
    Check(packed.ok, packed.ok ? "pack state archive" : "pack state archive: " + packed.error.message);
    // SBXSTATE: An attempted overwrite must preserve the user's existing archive byte-for-byte.
    if (packed.ok) {
        const std::string original_archive = ReadText(archive);
        auto duplicate_pack = sbxstate::PackDirectory(source.u8string(), archive.u8string(), options);
        Check(!duplicate_pack.ok && duplicate_pack.error.code == sbxstate::ErrorCode::DestinationExists,
              "pack refuses an existing archive output");
        Check(ReadText(archive) == original_archive, "existing archive output remains unchanged after refused pack");
    }

    auto verified = sbxstate::VerifyArchive(archive.u8string());
    Check(verified.ok, verified.ok ? "verify state archive" : "verify state archive: " + verified.error.message);
    if (verified.ok) {
        Check(verified.value.kind == sbxstate::ArchiveKind::State, "state archive kind");
        Check(verified.value.entries.size() >= 5, "archive contains manifest, target and box entries");

        auto limited_options = options;
        limited_options.max_total_bytes = verified.value.total_uncompressed_bytes - 1;
        const fs::path limited_total_archive = archives / "total-limit.sbxstate";
        auto limited_total_pack = sbxstate::PackDirectory(source.u8string(), limited_total_archive.u8string(), limited_options);
        Check(!limited_total_pack.ok && limited_total_pack.error.code == sbxstate::ErrorCode::LimitExceeded && !fs::exists(limited_total_archive), "pack total-size limit includes manifest and target.json");

        sbxstate::VerifyOptions limited_verify_options;
        limited_verify_options.max_total_bytes = verified.value.total_uncompressed_bytes - 1;
        auto limited_total_verify = sbxstate::VerifyArchive(archive.u8string(), limited_verify_options);
        Check(!limited_total_verify.ok && limited_total_verify.error.code == sbxstate::ErrorCode::LimitExceeded, "verify total-size limit matches pack accounting");
    }

    const fs::path restored = root / "restored-layout";
    auto extracted = sbxstate::ExtractArchive(archive.u8string(), restored.u8string());
    Check(extracted.ok, extracted.ok ? "extract verified archive" : "extract verified archive: " + extracted.error.message);
    if (extracted.ok) {
        Check(ReadText(restored / "box" / "drive" / "C" / "Users" / "Test" / "state.txt") == "hello\nworld\n", "round-trip file contents");
        Check(fs::is_directory(restored / "box" / "empty-dir"), "round-trip empty directory");
        Check(ReadText(restored / "box" / fs::u8path("日本語.txt")) == "nihongo", "round-trip Unicode filename");
        Check(fs::exists(restored / "manifest.json") && fs::exists(restored / "target.json"), "round-trip metadata files");
#if !defined(_WIN32) && defined(__unix__)
        struct stat destination_stat{};
        Check(::stat(restored.c_str(), &destination_stat) == 0 && (destination_stat.st_mode & 0077) == 0, "extracted destination is owner-only");
#endif
    }

    const fs::path memory_source = root / "memory-capture";
    fs::create_directories(memory_source / "regions", ec);
    Check(!ec, "create memory capture fixture");
    Check(WriteText(memory_source / "regions.json",
                    "{\"format\":\"sbxstate-memory-capture\",\"restore_ready\":false}"),
          "write memory capture metadata");
    Check(WriteText(memory_source / "regions" / "region-000000.bin", "captured-page-bytes"),
          "write memory region fixture");
    sbxstate::PackOptions memory_options = options;
    memory_options.memory_snapshot_directory = memory_source.u8string();
    const fs::path memory_archive = archives / "memory-roundtrip.sbxstate";
    auto memory_pack = sbxstate::PackDirectory(source.u8string(), memory_archive.u8string(), memory_options);
    Check(memory_pack.ok, memory_pack.ok ? "pack memory snapshot entries" : "pack memory snapshot entries: " + memory_pack.error.message);
    auto memory_verify = memory_pack.ok ? sbxstate::VerifyArchive(memory_archive.u8string())
                                        : sbxstate::Result<sbxstate::ArchiveInfo>::Failure(memory_pack.error);
    Check(memory_verify.ok, memory_verify.ok ? "verify memory snapshot entries" : "verify memory snapshot entries: " + memory_verify.error.message);
    if (memory_verify.ok) {
        bool has_regions_json = false;
        bool has_region_binary = false;
        for (const auto& entry : memory_verify.value.entries) {
            if (entry.path == "memory/regions.json") has_regions_json = true;
            if (entry.path == "memory/regions/region-000000.bin") has_region_binary = true;
        }
        Check(has_regions_json && has_region_binary, ".sbxstate contains memory metadata and region bytes");
    }
    const fs::path memory_restored = root / "memory-restored";
    auto memory_extract = memory_pack.ok ? sbxstate::ExtractArchive(memory_archive.u8string(), memory_restored.u8string())
                                         : sbxstate::Result<void>::Failure(memory_pack.error);
    Check(memory_extract.ok && ReadText(memory_restored / "memory" / "regions" / "region-000000.bin") == "captured-page-bytes",
          "extract memory region bytes under top-level memory directory");

    sbxstate::PackOptions malformed_memory_options = options;
    const fs::path malformed_memory = root / "malformed-memory-capture";
    fs::create_directories(malformed_memory, ec);
    Check(WriteText(malformed_memory / "regions.json", "{\"format\":"), "write malformed memory metadata fixture");
    malformed_memory_options.memory_snapshot_directory = malformed_memory.u8string();
    const fs::path malformed_memory_archive = archives / "malformed-memory.sbxstate";
    auto malformed_memory_pack = sbxstate::PackDirectory(source.u8string(), malformed_memory_archive.u8string(), malformed_memory_options);
    Check(!malformed_memory_pack.ok && malformed_memory_pack.error.code == sbxstate::ErrorCode::InvalidArgument && !fs::exists(malformed_memory_archive),
          "reject malformed memory snapshot metadata");
    sbxstate::PackOptions baseline_with_memory;
    baseline_with_memory.kind = sbxstate::ArchiveKind::Baseline;
    baseline_with_memory.box_name = "TestBox";
    baseline_with_memory.memory_snapshot_directory = memory_source.u8string();
    const fs::path baseline_memory_archive = archives / "baseline-memory.sbxbase";
    auto baseline_memory_pack = sbxstate::PackDirectory(source.u8string(), baseline_memory_archive.u8string(), baseline_with_memory);
    Check(!baseline_memory_pack.ok && baseline_memory_pack.error.code == sbxstate::ErrorCode::InvalidArgument && !fs::exists(baseline_memory_archive),
          "reject memory capture data in a baseline archive");
    const fs::path missing_memory_metadata = root / "missing-memory-metadata";
    fs::create_directories(missing_memory_metadata / "regions", ec);
    Check(WriteText(missing_memory_metadata / "regions" / "region-000000.bin", "data-without-metadata"),
          "write memory fixture without metadata");
    sbxstate::PackOptions missing_memory_options = options;
    missing_memory_options.memory_snapshot_directory = missing_memory_metadata.u8string();
    const fs::path missing_memory_archive = archives / "missing-memory-metadata.sbxstate";
    auto missing_memory_pack = sbxstate::PackDirectory(source.u8string(), missing_memory_archive.u8string(), missing_memory_options);
    Check(!missing_memory_pack.ok && missing_memory_pack.error.code == sbxstate::ErrorCode::InvalidArgument && !fs::exists(missing_memory_archive),
          "reject a memory snapshot without regions.json");

    sbxstate::PackOptions invalid_target_options = options;
    invalid_target_options.target_json = "{\"executable\":}";
    const fs::path invalid_target_pack_path = archives / "invalid-target-pack.sbxstate";
    auto invalid_target_pack = sbxstate::PackDirectory(source.u8string(), invalid_target_pack_path.u8string(), invalid_target_options);
    Check(!invalid_target_pack.ok && invalid_target_pack.error.code == sbxstate::ErrorCode::InvalidArgument && !fs::exists(invalid_target_pack_path), "pack rejects malformed target.json");

    const fs::path invalid_target_archive = archives / "invalid-target-json.sbxstate";
    Check(WriteInvalidTargetJsonArchive(invalid_target_archive), "create invalid target.json fixture with valid checksums");
    auto invalid_target_verify = sbxstate::VerifyArchive(invalid_target_archive.u8string());
    Check(!invalid_target_verify.ok && invalid_target_verify.error.code == sbxstate::ErrorCode::InvalidArchive, "verify rejects malformed target.json after checksum validation");
    const fs::path invalid_target_destination = root / "invalid-target-destination";
    auto invalid_target_extract = sbxstate::ExtractArchive(invalid_target_archive.u8string(), invalid_target_destination.u8string());
    Check(!invalid_target_extract.ok && invalid_target_extract.error.code == sbxstate::ErrorCode::InvalidArchive && !fs::exists(invalid_target_destination), "extract rejects malformed target.json without publishing staging");

    const fs::path existing = root / "existing-destination";
    fs::create_directories(existing, ec);
    WriteText(existing / "sentinel.txt", "do not replace");
    auto refused = sbxstate::ExtractArchive(archive.u8string(), existing.u8string());
    Check(!refused.ok && refused.error.code == sbxstate::ErrorCode::DestinationExists, "refuse existing extraction destination");
    Check(ReadText(existing / "sentinel.txt") == "do not replace", "existing destination remains untouched");

    sbxstate::PackOptions baseline_options;
    baseline_options.kind = sbxstate::ArchiveKind::Baseline;
    baseline_options.box_name = "TestBox";
    const fs::path baseline = archives / "installer.sbxbase";
    auto baseline_pack = sbxstate::PackDirectory(source.u8string(), baseline.u8string(), baseline_options);
    auto baseline_verify = baseline_pack.ok ? sbxstate::VerifyArchive(baseline.u8string()) : sbxstate::Result<sbxstate::ArchiveInfo>::Failure(baseline_pack.error);
    Check(baseline_verify.ok && baseline_verify.value.kind == sbxstate::ArchiveKind::Baseline, "baseline archive kind and manifest");

    sbxstate::BaselineSaveOptions baseline_save_options;
    baseline_save_options.name = "Installer baseline";
    baseline_save_options.memo = "初回インストール直後";
    baseline_save_options.max_generations = 1;
    auto unconfirmed_baseline_save = sbxstate::SaveBaseline(source.u8string(), archives.u8string(), baseline_save_options);
    Check(!unconfirmed_baseline_save.ok && unconfirmed_baseline_save.error.code == sbxstate::ErrorCode::RestorePreconditionFailed,
          "baseline save requires process-stop and hive-unload confirmations");
    baseline_save_options.confirm_all_box_processes_stopped = true;
    baseline_save_options.confirm_registry_hives_unloaded = true;
    baseline_save_options.pack_options.box_name = "TestBox";
    auto saved_baseline = sbxstate::SaveBaseline(source.u8string(), archives.u8string(), baseline_save_options);
    Check(saved_baseline.ok && fs::exists(fs::u8path(saved_baseline.value.archive_file)),
          saved_baseline.ok ? "save named baseline generation" : "save baseline: " + saved_baseline.error.message);
    if (saved_baseline.ok) {
        Check(fs::exists(archives / ".sbxstate-baseline-generations.lock"),
              "baseline saves serialize the generation-cap check with a persistent store lock");
        auto baseline_metadata = sbxstate::VerifyArchive(saved_baseline.value.archive_file);
        Check(baseline_metadata.ok && baseline_metadata.value.kind == sbxstate::ArchiveKind::Baseline &&
              baseline_metadata.value.baseline_name == "Installer baseline" &&
              baseline_metadata.value.baseline_memo == "初回インストール直後",
              "baseline archive verifies its UTF-8 display name and memo");
        auto capped_baseline = sbxstate::SaveBaseline(source.u8string(), archives.u8string(), baseline_save_options);
        Check(!capped_baseline.ok && capped_baseline.error.code == sbxstate::ErrorCode::LimitExceeded,
              "baseline generation cap refuses a save without deleting prior generations");

        const fs::path nested_baseline_store = source / "nested-baselines";
        fs::create_directories(nested_baseline_store, ec);
        auto nested_store_save = sbxstate::SaveBaseline(source.u8string(), nested_baseline_store.u8string(), baseline_save_options);
        Check(!nested_store_save.ok && nested_store_save.error.code == sbxstate::ErrorCode::UnsafePath,
              "baseline store inside FileRootPath is rejected");
#ifdef _WIN32
        const fs::path case_alias_box = source.parent_path() / "SOURCE-BOX";
        auto case_alias_nested_store = sbxstate::SaveBaseline(case_alias_box.u8string(), nested_baseline_store.u8string(), baseline_save_options);
        Check(!case_alias_nested_store.ok && case_alias_nested_store.error.code == sbxstate::ErrorCode::UnsafePath,
              "Windows case-insensitive FileRootPath alias cannot bypass nested baseline-store rejection");
        const fs::path trailing_dot_alias_box = source.parent_path() / "source-box.";
        auto trailing_dot_nested_store = sbxstate::SaveBaseline(trailing_dot_alias_box.u8string(), nested_baseline_store.u8string(), baseline_save_options);
        Check(!trailing_dot_nested_store.ok,
              "Windows trailing-dot FileRootPath alias cannot place a baseline store inside the box");

        const fs::path case_box = root / "case-box";
        const fs::path case_store = root / "case-baselines";
        fs::create_directories(case_box, ec);
        fs::create_directories(case_store, ec);
        Check(!ec && WriteText(case_box / "state.txt", "case identity"), "create Windows baseline case-alias fixture");
        auto case_first = sbxstate::SaveBaseline(case_box.u8string(), case_store.u8string(), baseline_save_options);
        const fs::path case_alias = case_box.parent_path() / "CASE-BOX";
        auto case_second = sbxstate::SaveBaseline(case_alias.u8string(), case_store.u8string(), baseline_save_options);
        Check(case_first.ok && !case_second.ok && case_second.error.code == sbxstate::ErrorCode::LimitExceeded,
              "Windows case aliases share one baseline generation-cap identity");
#endif

        const fs::path baseline_target_parent = root / "baseline-reset-parent";
        const fs::path baseline_target = baseline_target_parent / "TestBox";
        fs::create_directories(baseline_target, ec);
        Check(!ec && WriteText(baseline_target / "old-state.txt", "preserve-before-baseline-reset"),
              "create baseline reset target with pre-reset data");
        sbxstate::TierARestoreOptions baseline_restore_options;
        auto unconfirmed_baseline_reset = sbxstate::ResetAppToBaseline(
            saved_baseline.value.archive_file, baseline_target.u8string(), baseline_restore_options);
        Check(!unconfirmed_baseline_reset.ok && unconfirmed_baseline_reset.error.code == sbxstate::ErrorCode::RestorePreconditionFailed &&
              ReadText(baseline_target / "old-state.txt") == "preserve-before-baseline-reset",
              "baseline reset requires safety attestations and leaves box unchanged when missing");
        baseline_restore_options.confirm_all_box_processes_stopped = true;
        baseline_restore_options.confirm_registry_hives_unloaded = true;
        auto reject_state_as_baseline = sbxstate::ResetAppToBaseline(
            archive.u8string(), baseline_target.u8string(), baseline_restore_options);
        Check(!reject_state_as_baseline.ok && reject_state_as_baseline.error.code == sbxstate::ErrorCode::InvalidArgument &&
              ReadText(baseline_target / "old-state.txt") == "preserve-before-baseline-reset",
              "baseline reset rejects a .sbxstate archive before changing the box");
        auto baseline_reset = sbxstate::ResetAppToBaseline(
            saved_baseline.value.archive_file, baseline_target.u8string(), baseline_restore_options);
        Check(baseline_reset.ok && baseline_reset.value.kind == sbxstate::ArchiveKind::Baseline &&
              baseline_reset.value.previous_box_backed_up && !baseline_reset.value.backup_directory.empty(),
              baseline_reset.ok ? "reset box to named baseline" : "reset baseline: " + baseline_reset.error.message);
        if (baseline_reset.ok) {
            const fs::path immediate_backup = fs::u8path(baseline_reset.value.backup_directory);
            Check(ReadText(immediate_backup / "old-state.txt") == "preserve-before-baseline-reset" &&
                  ReadText(baseline_target / "drive" / "C" / "Users" / "Test" / "state.txt") == "hello\nworld\n" &&
                  !fs::exists(baseline_target / "old-state.txt"),
                  "baseline reset swaps the full box and preserves the immediately previous state as .sbxbak");
            Check(WriteText(baseline_target / "after-reset.txt", "must-remain-on-cap-refusal"),
                  "write post-reset marker before backup-generation refusal");
            baseline_restore_options.max_backup_generations = 1;
            auto capped_baseline_reset = sbxstate::ResetAppToBaseline(
                saved_baseline.value.archive_file, baseline_target.u8string(), baseline_restore_options);
            Check(!capped_baseline_reset.ok && capped_baseline_reset.error.code == sbxstate::ErrorCode::LimitExceeded &&
                  ReadText(baseline_target / "after-reset.txt") == "must-remain-on-cap-refusal" &&
                  fs::exists(immediate_backup / "old-state.txt"),
                  "baseline reset backup cap stops before changing current box or deleting prior backup");
        }

        const fs::path baseline_swap_archive = archives / "baseline-swap-target.sbxbase";
        fs::copy_file(saved_baseline.value.archive_file, baseline_swap_archive, fs::copy_options::overwrite_existing, ec);
        const fs::path baseline_swap_box = root / "baseline-swap-box";
        fs::create_directories(baseline_swap_box, ec);
        Check(!ec && WriteText(baseline_swap_box / "old-state.txt", "preserve-before-kind-swap"),
              "create baseline archive kind-swap fixture");
        sbxstate::SetTierARestoreTestArchiveReplacementForTesting(archive.u8string());
        sbxstate::SetTierARestoreTestFaultMaskForTesting(
            static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::ReplaceArchiveAfterVerification));
        auto baseline_kind_swap = sbxstate::ResetAppToBaseline(
            baseline_swap_archive.u8string(), baseline_swap_box.u8string(), baseline_restore_options);
        sbxstate::SetTierARestoreTestFaultMaskForTesting(0);
        sbxstate::SetTierARestoreTestArchiveReplacementForTesting("");
        Check(!baseline_kind_swap.ok && baseline_kind_swap.error.code == sbxstate::ErrorCode::IntegrityError &&
              ReadText(baseline_swap_box / "old-state.txt") == "preserve-before-kind-swap" &&
              CountPathsWithPrefix(root, "baseline-swap-box") == 1,
              "baseline-only reset rejects a state archive swapped in after initial verification");
    }

    const fs::path version10 = archives / "manifest-version-10.sbxstate";
    Check(WriteUnsupportedManifestVersionArchive(version10), "create unsupported manifest-version fixture");
    auto version10_result = sbxstate::VerifyArchive(version10.u8string());
    Check(!version10_result.ok && version10_result.error.code == sbxstate::ErrorCode::UnsupportedVersion, "reject format_version 10 instead of matching its version-1 prefix");

    const fs::path impossible_tree = archives / "file-as-parent.sbxstate";
    Check(WriteFileAncestorArchive(impossible_tree), "create structurally impossible tree fixture");
    auto impossible_tree_result = sbxstate::VerifyArchive(impossible_tree.u8string());
    Check(!impossible_tree_result.ok && impossible_tree_result.error.code == sbxstate::ErrorCode::InvalidArchive, "reject files used as parents of child entries");

    sbxstate::PackOptions small_manifest_options;
    small_manifest_options.max_manifest_bytes = 1;
    const fs::path limited_archive = archives / "manifest-limit.sbxstate";
    auto limited_pack = sbxstate::PackDirectory(source.u8string(), limited_archive.u8string(), small_manifest_options);
    Check(!limited_pack.ok && limited_pack.error.code == sbxstate::ErrorCode::LimitExceeded && !fs::exists(limited_archive), "refuse an oversized generated manifest");

#ifndef _WIN32
    const fs::path windows_invalid_source = root / "windows-invalid-name-box";
    fs::create_directories(windows_invalid_source, ec);
    WriteText(windows_invalid_source / "bad?.txt", "x");
    auto invalid_name_pack = sbxstate::PackDirectory(windows_invalid_source.u8string(), (archives / "invalid-name.sbxstate").u8string());
    Check(!invalid_name_pack.ok && invalid_name_pack.error.code == sbxstate::ErrorCode::UnsafePath, "reject Win32-invalid filename characters");

    const fs::path reserved_source = root / "reserved-device-name-box";
    fs::create_directories(reserved_source, ec);
    WriteText(reserved_source / "COM¹.txt", "x");
    auto reserved_name_pack = sbxstate::PackDirectory(reserved_source.u8string(), (archives / "reserved-name.sbxstate").u8string());
    Check(!reserved_name_pack.ok && reserved_name_pack.error.code == sbxstate::ErrorCode::UnsafePath, "reject superscript Windows device aliases");

    const fs::path collision_source = root / "case-collision-box";
    fs::create_directories(collision_source, ec);
    WriteText(collision_source / "Data.txt", "A");
    WriteText(collision_source / "data.txt", "B");
    auto collision_pack = sbxstate::PackDirectory(collision_source.u8string(), (archives / "case-collision.sbxstate").u8string());
    Check(!collision_pack.ok && collision_pack.error.code == sbxstate::ErrorCode::UnsafePath, "reject case-insensitive Windows path collisions");

    const fs::path unicode_collision_source = root / "unicode-case-collision-box";
    fs::create_directories(unicode_collision_source, ec);
    WriteText(unicode_collision_source / fs::u8path("А.txt"), "A");
    WriteText(unicode_collision_source / fs::u8path("а.txt"), "a");
    auto unicode_collision_pack = sbxstate::PackDirectory(unicode_collision_source.u8string(), (archives / "unicode-case-collision.sbxstate").u8string());
    Check(!unicode_collision_pack.ok && unicode_collision_pack.error.code == sbxstate::ErrorCode::UnsafePath, "reject non-ASCII Windows case-insensitive path collisions");

    const fs::path greek_collision_source = root / "greek-case-collision-box";
    fs::create_directories(greek_collision_source, ec);
    WriteText(greek_collision_source / fs::u8path("ΣA.txt"), "upper sigma");
    WriteText(greek_collision_source / fs::u8path("ςa.txt"), "final sigma");
    auto greek_collision_pack = sbxstate::PackDirectory(greek_collision_source.u8string(), (archives / "greek-case-collision.sbxstate").u8string());
    Check(!greek_collision_pack.ok && greek_collision_pack.error.code == sbxstate::ErrorCode::UnsafePath, "fold Greek sigma variants using Windows-compatible uppercase comparison");
#endif

#if !defined(_WIN32) && defined(__unix__)
    if (::geteuid() != 0) {
        const fs::path restricted_source = root / "restricted-box";
        const fs::path restricted_subdir = restricted_source / "no-read";
        fs::create_directories(restricted_subdir, ec);
        WriteText(restricted_subdir / "hidden.txt", "x");
        fs::permissions(restricted_subdir, fs::perms::none, ec);
        const fs::path partial_archive = archives / "partial-on-traversal-error.sbxstate";
        auto restricted_pack = sbxstate::PackDirectory(restricted_source.u8string(), partial_archive.u8string());
        fs::permissions(restricted_subdir, fs::perms::owner_all, ec);
        Check(!restricted_pack.ok && !fs::exists(partial_archive), "fail instead of producing a partial archive after traversal error");
    } else {
        std::cout << "[SKIP] traversal-permission test requires a non-root account\n";
    }
#endif

    const fs::path corrupt = archives / "corrupt.sbxstate";
    fs::copy_file(archive, corrupt, fs::copy_options::overwrite_existing, ec);
    if (!ec) {
        const auto length = fs::file_size(corrupt, ec);
        std::fstream file(corrupt, std::ios::binary | std::ios::in | std::ios::out);
        if (file && length > 12) {
            file.seekg(static_cast<std::streamoff>(length / 2));
            char byte = 0;
            file.read(&byte, 1);
            byte = static_cast<char>(byte ^ 0x5a);
            file.seekp(static_cast<std::streamoff>(length / 2));
            file.write(&byte, 1);
            file.close();
            auto corruption = sbxstate::VerifyArchive(corrupt.u8string());
            Check(!corruption.ok, "reject corrupted Zstandard/checksum data");
        } else Check(false, "prepare corruption test");
    } else Check(false, "copy archive for corruption test");

    const fs::path corrupt_destination = root / "corrupt-extract-destination";
    // SBXSTATE: Invalid input must not publish a destination or strand its staging directory.
    auto corrupt_extract = sbxstate::ExtractArchive(corrupt.u8string(), corrupt_destination.u8string());
    Check(!corrupt_extract.ok && !fs::exists(corrupt_destination), "corrupt archive does not publish an extraction destination");
    Check(!HasPathWithPrefix(root, corrupt_destination.filename().string() + ".sbxstate-tmp-"),
          "corrupt archive failure removes its staging directory");

    const fs::path attack = archives / "traversal.sbxstate";
    const fs::path attack_dest = root / "attack-destination";
    Check(WriteTraversalArchive(attack), "create traversal fixture");
    auto traversal = sbxstate::ExtractArchive(attack.u8string(), attack_dest.u8string());
    Check(!traversal.ok && traversal.error.code == sbxstate::ErrorCode::UnsafePath, "reject path traversal entry");
    Check(!fs::exists(root / "escape"), "traversal did not create an escaped path");
    Check(!fs::exists(attack_dest), "failed extraction removed staging directory");

    const fs::path symlink_source = root / "symlink-box";
    fs::create_directories(symlink_source, ec);
    std::error_code link_ec;
    fs::create_symlink(source / "settings.ini", symlink_source / "linked.ini", link_ec);
    if (!link_ec) {
        auto symlink_pack = sbxstate::PackDirectory(symlink_source.u8string(), (archives / "symlink.sbxstate").u8string());
        Check(!symlink_pack.ok && symlink_pack.error.code == sbxstate::ErrorCode::UnsafePath, "reject symlink/reparse input");
    } else {
        std::cout << "[SKIP] symlink test unavailable on this host\n";
    }

    const fs::path tier_a_parent = root / "tier-a-parent";
    const fs::path tier_a_box = tier_a_parent / "TestBox";
    fs::create_directories(tier_a_box, ec);
    Check(!ec && WriteText(tier_a_box / "old-state.txt", "preserve-before-restore"), "create Tier A pre-restore box");
#if !defined(_WIN32) && defined(__unix__)
    const auto tier_a_box_permissions = fs::status(tier_a_box, ec).permissions();
    Check(!ec, "read existing POSIX box permissions for staged-root test");
#endif
    sbxstate::TierARestoreOptions tier_a_options;
    auto unconfirmed_restore = sbxstate::RestoreTierAFromArchive(archive.u8string(), tier_a_box.u8string(), tier_a_options);
    Check(!unconfirmed_restore.ok && unconfirmed_restore.error.code == sbxstate::ErrorCode::RestorePreconditionFailed,
          "Tier A restore requires explicit stopped-process and unloaded-hive confirmations");
    Check(ReadText(tier_a_box / "old-state.txt") == "preserve-before-restore", "missing confirmation leaves the existing box untouched");

    tier_a_options.confirm_all_box_processes_stopped = true;
    tier_a_options.confirm_registry_hives_unloaded = true;
    auto tier_a_restore = sbxstate::RestoreTierAFromArchive(memory_archive.u8string(), tier_a_box.u8string(), tier_a_options);
    Check(tier_a_restore.ok, tier_a_restore.ok ? "apply Tier A state from a memory-bearing archive" : "apply Tier A state: " + tier_a_restore.error.message);
    if (tier_a_restore.ok) {
        Check(tier_a_restore.value.previous_box_backed_up && !tier_a_restore.value.backup_directory.empty(), "Tier A restore reports automatic .sbxbak location");
        Check(ReadText(fs::u8path(tier_a_restore.value.backup_directory) / "old-state.txt") == "preserve-before-restore", "automatic .sbxbak preserves previous box contents");
        Check(ReadText(tier_a_box / "drive" / "C" / "Users" / "Test" / "state.txt") == "hello\nworld\n", "Tier A restore publishes verified box files");
        Check(!fs::exists(tier_a_box / "old-state.txt"), "Tier A restore replaces rather than merges old box contents");
        Check(!fs::exists(tier_a_box / "memory"), "Tier A restore deliberately does not materialize memory/ entries");
#if !defined(_WIN32) && defined(__unix__)
        Check(fs::status(tier_a_box, ec).permissions() == tier_a_box_permissions && !ec,
              "Tier A staged root retains the existing POSIX box permissions");
#endif
    }

    const fs::path implicit_directory_archive = archives / "implicit-directory.sbxstate";
    Check(WriteImplicitDirectoryArchive(implicit_directory_archive), "create archive that omits an implicit parent-directory entry");
    auto implicit_directory_verify = sbxstate::VerifyArchive(implicit_directory_archive.u8string());
    Check(implicit_directory_verify.ok, implicit_directory_verify.ok ? "verify archive with an implicit parent directory" : "verify implicit-directory archive: " + implicit_directory_verify.error.message);
    auto implicit_directory_restore = sbxstate::RestoreTierAFromArchive(implicit_directory_archive.u8string(), tier_a_box.u8string(), tier_a_options);
    Check(implicit_directory_restore.ok, implicit_directory_restore.ok ? "restore archive with an implicit parent directory" : "restore implicit-directory archive: " + implicit_directory_restore.error.message);
    if (implicit_directory_restore.ok) {
        Check(ReadText(tier_a_box / "implicit" / "deep.txt") == "x", "Tier A materializes implicit parent directories safely");
    }

    const fs::path replacement_box = tier_a_parent / "SwapBox";
    fs::create_directories(replacement_box, ec);
    Check(!ec && WriteText(replacement_box / "old.txt", "old swap state"), "create archive-swap fixture");
    const fs::path swap_target_archive = archives / "swap-target.sbxstate";
    fs::copy_file(archive, swap_target_archive, fs::copy_options::overwrite_existing, ec);
    Check(!ec, "copy archive for verification-to-materialization swap test");
    sbxstate::SetTierARestoreTestArchiveReplacementForTesting(implicit_directory_archive.u8string());
    sbxstate::SetTierARestoreTestFaultMaskForTesting(
        static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::ReplaceArchiveAfterVerification));
    auto swapped_archive_restore = sbxstate::RestoreTierAFromArchive(swap_target_archive.u8string(), replacement_box.u8string(), tier_a_options);
    sbxstate::SetTierARestoreTestFaultMaskForTesting(0);
    sbxstate::SetTierARestoreTestArchiveReplacementForTesting("");
    Check(!swapped_archive_restore.ok && swapped_archive_restore.error.code == sbxstate::ErrorCode::IntegrityError &&
          ReadText(replacement_box / "old.txt") == "old swap state",
          "archive replacement between verification and materialization is rejected before backup/publication");
    Check(CountPathsWithPrefix(tier_a_parent, "SwapBox") == 1 &&
          !HasPathWithPrefix(tier_a_parent, "SwapBox.sbxbak"),
          "archive swap rejection removes its private staging path and never creates a backup");

    const fs::path injected_parent = root / "restore-failure-injection";
    const fs::path publish_failure_box = injected_parent / "PublishBox";
    fs::create_directories(publish_failure_box, ec);
    Check(!ec && WriteText(publish_failure_box / "old.txt", "old publish state"), "create publish-failure fixture");
    sbxstate::SetTierARestoreTestFaultMaskForTesting(
        static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::Publish));
    auto publish_failure = sbxstate::RestoreTierAFromArchive(archive.u8string(), publish_failure_box.u8string(), tier_a_options);
    sbxstate::SetTierARestoreTestFaultMaskForTesting(0);
    Check(!publish_failure.ok && ReadText(publish_failure_box / "old.txt") == "old publish state",
          "injected publish failure rolls the old box back to its destination");
    Check(!HasPathWithPrefix(injected_parent, "PublishBox.sbxbak"), "successful rollback consumes its temporary backup path");

    const fs::path rollback_failure_box = injected_parent / "RollbackBox";
    fs::create_directories(rollback_failure_box, ec);
    Check(!ec && WriteText(rollback_failure_box / "old.txt", "old rollback state"), "create rollback-failure fixture");
    const std::uint32_t publish_and_rollback_faults =
        static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::Publish) |
        static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::Rollback);
    sbxstate::SetTierARestoreTestFaultMaskForTesting(publish_and_rollback_faults);
    auto rollback_failure = sbxstate::RestoreTierAFromArchive(archive.u8string(), rollback_failure_box.u8string(), tier_a_options);
    sbxstate::SetTierARestoreTestFaultMaskForTesting(0);
    Check(!rollback_failure.ok && !fs::exists(rollback_failure_box) &&
          HasPathWithPrefix(injected_parent, "RollbackBox.sbxbak") &&
          CountPathsWithPrefix(injected_parent, "RollbackBox") >= 2,
          "injected rollback failure retains both the old backup and private new stage");
    Check(!rollback_failure.ok && rollback_failure.error.message.find("RollbackBox.sbxbak") != std::string::npos &&
          rollback_failure.error.message.find("非公開の新ステージも保持") != std::string::npos,
          "rollback failure reports the retained backup and stage paths");

    const fs::path cleanup_failure_box = injected_parent / "CleanupBox";
    fs::create_directories(cleanup_failure_box, ec);
    Check(!ec && WriteText(cleanup_failure_box / "old.txt", "old cleanup state"), "create cleanup-failure fixture");
    const std::uint32_t security_and_cleanup_faults =
        static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::RootSecurity) |
        static_cast<std::uint32_t>(sbxstate::TierARestoreTestFault::Cleanup);
    sbxstate::SetTierARestoreTestFaultMaskForTesting(security_and_cleanup_faults);
    auto cleanup_failure = sbxstate::RestoreTierAFromArchive(archive.u8string(), cleanup_failure_box.u8string(), tier_a_options);
    sbxstate::SetTierARestoreTestFaultMaskForTesting(0);
    Check(!cleanup_failure.ok && ReadText(cleanup_failure_box / "old.txt") == "old cleanup state" &&
          CountPathsWithPrefix(injected_parent, "CleanupBox") >= 2,
          "injected cleanup failure rolls back and leaves the stage available for recovery");
    Check(!cleanup_failure.ok && cleanup_failure.error.message.find("非公開ステージの削除にも失敗") != std::string::npos &&
          cleanup_failure.error.message.find("cleanup=") != std::string::npos,
          "cleanup failure reports its native error and remaining stage path");

    const fs::path tier_a_new_box = tier_a_parent / "NewBox";
    auto missing_box_restore = sbxstate::RestoreTierAFromArchive(archive.u8string(), tier_a_new_box.u8string(), tier_a_options);
    Check(!missing_box_restore.ok && missing_box_restore.error.code == sbxstate::ErrorCode::InvalidArgument &&
          !fs::exists(tier_a_new_box), "Tier A restore refuses a missing FileRootPath without a DACL template");

    const std::string before_corrupt_restore = ReadText(tier_a_box / "drive" / "C" / "Users" / "Test" / "state.txt");
    auto corrupt_tier_a = sbxstate::RestoreTierAFromArchive(corrupt.u8string(), tier_a_box.u8string(), tier_a_options);
    Check(!corrupt_tier_a.ok && ReadText(tier_a_box / "drive" / "C" / "Users" / "Test" / "state.txt") == before_corrupt_restore,
          "corrupt archive is rejected before changing the live box tree");

    const fs::path registry_parent = root / "registry-maintenance-parent";
    const fs::path registry_box = registry_parent / "RegistryBox";
    fs::create_directories(registry_box, ec);
    Check(!ec && WriteText(registry_box / "RegHive", "registry-hive-data") &&
          WriteText(registry_box / "RegHive.LOG1", "registry-log-one") &&
          WriteText(registry_box / "reghive.log2", "registry-log-two") &&
          WriteText(registry_box / "FilePaths.dat", "must-remain"),
          "create Registry Only fixture with hive, logs, and unrelated box data");
    sbxstate::RegistryMaintenanceOptions registry_options;
    auto unconfirmed_registry_reset = sbxstate::ResetRegistryOnly(registry_box.u8string(), registry_options);
    Check(!unconfirmed_registry_reset.ok && unconfirmed_registry_reset.error.code == sbxstate::ErrorCode::RestorePreconditionFailed &&
          fs::exists(registry_box / "RegHive"), "Registry Only reset requires process-stop and hive-unload confirmations");

    registry_options.confirm_all_box_processes_stopped = true;
    registry_options.confirm_registry_hives_unloaded = true;
    registry_options.minimum_free_space_bytes = 1;
    registry_options.max_wait_ms = 0;
    const fs::path registry_failure_box = registry_parent / "RegistryFailureBox";
    fs::create_directories(registry_failure_box, ec);
    Check(!ec && WriteText(registry_failure_box / "RegHive", "rollback-hive") &&
          WriteText(registry_failure_box / "RegHive.LOG1", "rollback-log"),
          "create partial registry-move failure fixture");
    sbxstate::SetRegistryMaintenanceTestFaultMaskForTesting(
        static_cast<std::uint32_t>(sbxstate::RegistryMaintenanceTestFault::FailSecondMove));
    auto injected_registry_move_failure = sbxstate::ResetRegistryOnly(registry_failure_box.u8string(), registry_options);
    sbxstate::SetRegistryMaintenanceTestFaultMaskForTesting(0);
    Check(!injected_registry_move_failure.ok &&
          ReadText(registry_failure_box / "RegHive") == "rollback-hive" &&
          ReadText(registry_failure_box / "RegHive.LOG1") == "rollback-log" &&
          !HasPathWithPrefix(registry_parent, "RegistryFailureBox.sbxbak-registry"),
          "partial Registry Only failure rolls moved files back and removes the empty backup");
    auto registry_reset = sbxstate::ResetRegistryOnly(registry_box.u8string(), registry_options);
    Check(registry_reset.ok && registry_reset.value.files_processed == 3 &&
          !registry_reset.value.backup_directory.empty(),
          registry_reset.ok ? "Registry Only reset backs up RegHive and all LOG* files" : "Registry Only reset: " + registry_reset.error.message);
    if (registry_reset.ok) {
        const fs::path registry_backup = fs::u8path(registry_reset.value.backup_directory);
        Check(!fs::exists(registry_box / "RegHive") && !fs::exists(registry_box / "RegHive.LOG1") &&
              !fs::exists(registry_box / "reghive.log2") && ReadText(registry_box / "FilePaths.dat") == "must-remain",
              "Registry Only reset removes only hive/log entries and preserves unrelated box files");
        Check(ReadText(registry_backup / "RegHive") == "registry-hive-data" &&
              ReadText(registry_backup / "RegHive.LOG1") == "registry-log-one" &&
              ReadText(registry_backup / "reghive.log2") == "registry-log-two",
              "Registry Only backup preserves original hive and log bytes");

        Check(WriteText(registry_box / "RegHive", "new-hive-must-not-be-overwritten"),
              "create conflicting hive before recovery test");
        auto conflicting_registry_restore = sbxstate::RestoreRegistryOnlyBackup(
            registry_box.u8string(), registry_backup.u8string(), registry_options);
        Check(!conflicting_registry_restore.ok && conflicting_registry_restore.error.code == sbxstate::ErrorCode::DestinationExists &&
              ReadText(registry_box / "RegHive") == "new-hive-must-not-be-overwritten",
              "registry recovery refuses to overwrite an existing hive");
        fs::remove(registry_box / "RegHive", ec);

        Check(WriteText(registry_box / "RegHive", "new-hive-for-generation-limit"),
              "prepare registry backup generation-limit test");
        registry_options.max_backup_generations = 1;
        auto capped_registry_reset = sbxstate::ResetRegistryOnly(registry_box.u8string(), registry_options);
        Check(!capped_registry_reset.ok && capped_registry_reset.error.code == sbxstate::ErrorCode::LimitExceeded &&
              ReadText(registry_box / "RegHive") == "new-hive-for-generation-limit",
              "registry backup generation cap refuses a reset without deleting the current hive");
        fs::remove(registry_box / "RegHive", ec);

        auto registry_recovery = sbxstate::RestoreRegistryOnlyBackup(
            registry_box.u8string(), registry_backup.u8string(), registry_options);
        Check(registry_recovery.ok && registry_recovery.value.files_processed == 3,
              registry_recovery.ok ? "Registry Only backup restores the original hive set" : "registry recovery: " + registry_recovery.error.message);
        Check(ReadText(registry_box / "RegHive") == "registry-hive-data" &&
              ReadText(registry_box / "RegHive.LOG1") == "registry-log-one" &&
              ReadText(registry_box / "reghive.log2") == "registry-log-two" &&
              ReadText(registry_box / "FilePaths.dat") == "must-remain" && !fs::exists(registry_backup),
              "registry recovery restores exact hive data, leaves other files, and consumes the backup directory");
    }

#if !defined(_WIN32) && defined(__unix__)
    const fs::path registry_root_target = registry_parent / "RegistryRootTarget";
    const fs::path registry_root_link = registry_parent / "RegistryRootLink";
    fs::create_directories(registry_root_target, ec);
    Check(!ec && WriteText(registry_root_target / "RegHive", "must-stay-in-real-root"),
          "create target box for root-path symlink refusal test");
    std::error_code registry_root_link_ec;
    fs::create_directory_symlink(registry_root_target, registry_root_link, registry_root_link_ec);
    if (!registry_root_link_ec) {
        auto registry_root_reparse_reset = sbxstate::ResetRegistryOnly(registry_root_link.u8string(), registry_options);
        Check(!registry_root_reparse_reset.ok && registry_root_reparse_reset.error.code == sbxstate::ErrorCode::UnsafePath &&
              ReadText(registry_root_target / "RegHive") == "must-stay-in-real-root",
              "Registry Only reset rejects a symlink FileRootPath without changing its target");
    } else {
        std::cout << "[SKIP] registry root symlink test unavailable on this host\n";
    }

    const fs::path registry_link_box = registry_parent / "RegistryLinkBox";
    fs::create_directories(registry_link_box, ec);
    const fs::path external_hive_target = registry_parent / "external-hive-target";
    Check(WriteText(external_hive_target, "outside-root"), "create external target for registry reparse test");
    std::error_code registry_link_ec;
    fs::create_symlink(external_hive_target, registry_link_box / "RegHive.LOG1", registry_link_ec);
    if (!registry_link_ec) {
        auto registry_reparse_reset = sbxstate::ResetRegistryOnly(registry_link_box.u8string(), registry_options);
        Check(!registry_reparse_reset.ok && registry_reparse_reset.error.code == sbxstate::ErrorCode::UnsafePath &&
              fs::is_symlink(fs::symlink_status(registry_link_box / "RegHive.LOG1")) &&
              ReadText(external_hive_target) == "outside-root",
              "Registry Only reset rejects a reparse-point hive without touching its external target");
    } else {
        std::cout << "[SKIP] registry symlink test unavailable on this host\n";
    }
#endif

#if !defined(_WIN32) && defined(__unix__)
    const fs::path tier_a_link = root / "tier-a-parent-link";
    std::error_code tier_a_link_ec;
    fs::create_directory_symlink(tier_a_parent, tier_a_link, tier_a_link_ec);
    if (!tier_a_link_ec) {
        auto reparse_restore = sbxstate::RestoreTierAFromArchive(archive.u8string(), (tier_a_link / "EscapedBox").u8string(), tier_a_options);
        Check(!reparse_restore.ok && reparse_restore.error.code == sbxstate::ErrorCode::UnsafePath,
              "Tier A restore refuses a symlink/reparse point in the destination path");
    } else {
        std::cout << "[SKIP] Tier A symlink-parent test unavailable on this host\n";
    }
#endif

    fs::remove_all(root, ec);
    if (failures == 0) std::cout << "All sbxstate tests passed.\n";
    return failures == 0 ? 0 : 1;
}
