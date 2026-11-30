#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace sbxstate {

enum class ErrorCode {
    InvalidArgument,
    IoError,
    CompressionError,
    DecompressionError,
    UnsupportedVersion,
    IntegrityError,
    UnsafePath,
    DestinationExists,
    LimitExceeded,
    InvalidArchive,
    RestorePreconditionFailed,
    InsufficientSpace
};

struct ErrorInfo {
    ErrorCode code{ErrorCode::InvalidArchive};
    std::int64_t native_code{0};
    std::string message;
};

template <typename T>
struct Result {
    bool ok{false};
    T value{};
    ErrorInfo error{};

    static Result Success(T v) {
        Result r;
        r.ok = true;
        r.value = std::move(v);
        return r;
    }
    static Result Failure(ErrorInfo e) {
        Result r;
        r.ok = false;
        r.error = std::move(e);
        return r;
    }
};

template <>
struct Result<void> {
    bool ok{false};
    ErrorInfo error{};

    static Result Success() {
        Result r;
        r.ok = true;
        return r;
    }
    static Result Failure(ErrorInfo e) {
        Result r;
        r.ok = false;
        r.error = std::move(e);
        return r;
    }
};

enum class ArchiveKind {
    State,
    Baseline
};

inline constexpr std::uint64_t kDefaultMaxManifestBytes = 4ULL * 1024 * 1024;
inline constexpr std::uint64_t kDefaultMaxTargetBytes = 4ULL * 1024 * 1024;

struct PackOptions {
    ArchiveKind kind{ArchiveKind::State};
    std::string box_name;
    std::string app_name;
    std::string baseline_name;
    std::string baseline_memo;
    std::string sandboxie_version;
    std::string boot_id;
    std::string os_build;
    std::string bitness;
    std::string target_json{"{\"executable\":\"\",\"arguments\":[],\"working_directory\":\"\",\"environment\":{}}"};
    // Optional process-memory capture tree; stored under the archive's top-level memory/.
    // This is capture data only and does not imply that the archive is restorable.
    std::string memory_snapshot_directory;
    int compression_level{3};
    std::uint64_t max_total_bytes{1ULL << 40};
    std::uint32_t max_entries{1000000};
    std::uint64_t max_manifest_bytes{kDefaultMaxManifestBytes};
};

struct VerifyOptions {
    std::uint64_t max_total_bytes{1ULL << 40};
    std::uint32_t max_entries{1000000};
    std::uint32_t max_path_bytes{32768};
    std::uint64_t max_manifest_bytes{kDefaultMaxManifestBytes};
    std::uint64_t max_target_bytes{kDefaultMaxTargetBytes};
};

struct TierARestoreOptions {
    // These are explicit caller attestations. The library cannot stop Sandboxie
    // processes or prove that the RegHive has been unloaded.
    bool confirm_all_box_processes_stopped{false};
    bool confirm_registry_hives_unloaded{false};
    std::uint32_t max_backup_generations{20};
    std::uint32_t max_wait_ms{5000};
    std::uint64_t minimum_free_space_bytes{1ULL << 20};
    VerifyOptions verification{};
};

#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
enum class TierARestoreTestFault : std::uint32_t {
    Publish = 1u << 0,
    RootSecurity = 1u << 1,
    Rollback = 1u << 2,
    Cleanup = 1u << 3,
    ReplaceArchiveAfterVerification = 1u << 4
};
void SetTierARestoreTestFaultMaskForTesting(std::uint32_t mask) noexcept;
void SetTierARestoreTestArchiveReplacementForTesting(const std::string& replacement_path);
enum class RegistryMaintenanceTestFault : std::uint32_t {
    FailSecondMove = 1u << 0
};
void SetRegistryMaintenanceTestFaultMaskForTesting(std::uint32_t mask) noexcept;
#endif

struct TierARestoreSummary {
    ArchiveKind kind{ArchiveKind::State};
    bool previous_box_backed_up{false};
    std::string backup_directory;
    std::uint64_t archive_entries{0};
    std::uint64_t box_payload_bytes{0};
};

struct RegistryMaintenanceOptions {
    // These are caller attestations only; this library cannot inspect Sandboxie state.
    bool confirm_all_box_processes_stopped{false};
    bool confirm_registry_hives_unloaded{false};
    std::uint32_t max_backup_generations{20};
    std::uint32_t max_wait_ms{5000};
    std::uint64_t max_registry_bytes{1ULL << 40};
    std::uint64_t minimum_free_space_bytes{1ULL << 20};
};

struct RegistryMaintenanceSummary {
    std::uint32_t files_processed{0};
    std::uint64_t bytes_processed{0};
    std::string backup_directory;
    std::string warning;
};

struct ArchiveEntryInfo {
    std::string path;
    std::uint64_t size{0};
    bool is_directory{false};
    std::string sha256;
};

struct ArchiveInfo {
    ArchiveKind kind{ArchiveKind::State};
    std::string baseline_name;
    std::string baseline_memo;
    std::vector<ArchiveEntryInfo> entries;
    std::uint64_t total_uncompressed_bytes{0};
};

struct BaselineSaveOptions {
    // Caller attestations only; this library does not inspect Sandboxie process/hive state.
    bool confirm_all_box_processes_stopped{false};
    bool confirm_registry_hives_unloaded{false};
    std::string name;
    std::string memo;
    std::uint32_t max_generations{20};
    std::uint64_t minimum_free_space_bytes{1ULL << 20};
    PackOptions pack_options{};
};

struct BaselineSaveSummary {
    std::string archive_file;
    std::string name;
    std::string memo;
};

// Packs a quiesced box directory into one Zstandard-framed .sbxstate/.sbxbase file.
// Existing output files are never overwritten. The caller is responsible for ensuring
// that box processes are stopped and registry hives are unloaded before taking the copy.
Result<void> PackDirectory(const std::string& source_directory,
                           const std::string& archive_file,
                           const PackOptions& options = {});

// Saves a named .sbxbase generation into a caller-selected store directory. The source
// must be quiesced; no existing generation is overwritten or automatically deleted.
Result<BaselineSaveSummary> SaveBaseline(const std::string& box_directory,
                                         const std::string& baseline_store_directory,
                                         const BaselineSaveOptions& options);

// Validates the container framing, format version, paths and SHA-256 for every entry.
Result<ArchiveInfo> VerifyArchive(const std::string& archive_file,
                                  const VerifyOptions& options = {});

// Extracts to a sibling staging directory and atomically renames it to destination.
// destination must not exist; this API never deletes or replaces existing box contents.
Result<void> ExtractArchive(const std::string& archive_file,
                            const std::string& destination_directory,
                            const VerifyOptions& options = {});

// Applies only the verified box/ tree; memory/, target.json, and other metadata
// are not restored and no target process is launched. The caller must stop every
// process in the box and ensure RegHive/RegHive.LOG* are unloaded first. If the
// destination exists, it is atomically moved to a unique sibling .sbxbak-* path
// before the staged box tree is published. On publish failure a rollback is
// attempted; root-security application failures also trigger rollback. If rollback
// fails, the old tree remains at the reported backup path.
// Per-file ACLs/metadata are not stored by this archive format; the existing root
// DACL (Windows) or rwx mode (POSIX) is applied after publishing the private stage.
// This primitive is not yet integrated with Sandboxie settings, process control,
// or SandMan UI. destination_box_directory must already exist as a normal directory.
Result<TierARestoreSummary> RestoreTierAFromArchive(
    const std::string& archive_file,
    const std::string& destination_box_directory,
    const TierARestoreOptions& options = {});

// Applies only a verified .sbxbase box/ tree. The current box is preserved as a sibling
// .sbxbak generation before publication; memory/ is ignored and no process is launched.
Result<TierARestoreSummary> ResetAppToBaseline(
    const std::string& baseline_archive_file,
    const std::string& destination_box_directory,
    const TierARestoreOptions& options = {});

// Moves only RegHive and RegHive.LOG* files to a private sibling .sbxbak-registry-* directory.
// The operation never traverses symlinks/reparse points and never deletes backup generations.
// Sandboxie process termination and hive unload are caller attestations, not verified here.
Result<RegistryMaintenanceSummary> ResetRegistryOnly(
    const std::string& box_directory,
    const RegistryMaintenanceOptions& options = {});

// Restores one registry backup into an empty RegHive/RegHive.LOG* set. Existing registry files
// are never overwritten. The backup must be a direct sibling produced by ResetRegistryOnly.
Result<RegistryMaintenanceSummary> RestoreRegistryOnlyBackup(
    const std::string& box_directory,
    const std::string& backup_directory,
    const RegistryMaintenanceOptions& options = {});

const char* ErrorCodeName(ErrorCode code) noexcept;

} // namespace sbxstate
