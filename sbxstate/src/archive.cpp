#include "sbxstate/archive.hpp"

#include <algorithm>
#include <array>
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
#include <atomic>
#endif
#include <cerrno>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <random>
#include <set>
#include <sstream>
#include <locale>
#include <streambuf>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <zstd.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <fcntl.h>
#include <io.h>
#include <sddl.h>
#include <sys/stat.h>
#else
#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#endif
#endif

namespace sbxstate {
namespace {

namespace fs = std::filesystem;
constexpr std::array<std::uint8_t, 8> kMagic{{'S', 'B', 'X', 'S', 'T', 'A', 'T', 'E'}};
constexpr std::uint32_t kFormatVersion = 1;
constexpr std::size_t kIoChunk = 128 * 1024;
using Digest = std::array<std::uint8_t, 32>;
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
std::atomic<std::uint32_t> g_tier_a_test_fault_mask{0};
std::string g_tier_a_test_archive_replacement;
std::atomic<std::uint32_t> g_registry_maintenance_test_fault_mask{0};

bool ConsumeTierARestoreTestFault(TierARestoreTestFault fault) {
    const std::uint32_t bit = static_cast<std::uint32_t>(fault);
    std::uint32_t current = g_tier_a_test_fault_mask.load(std::memory_order_relaxed);
    while ((current & bit) != 0) {
        if (g_tier_a_test_fault_mask.compare_exchange_weak(
                current, current & ~bit, std::memory_order_relaxed, std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

bool ConsumeRegistryMaintenanceTestFault(RegistryMaintenanceTestFault fault) {
    const std::uint32_t bit = static_cast<std::uint32_t>(fault);
    std::uint32_t current = g_registry_maintenance_test_fault_mask.load(std::memory_order_relaxed);
    while ((current & bit) != 0) {
        if (g_registry_maintenance_test_fault_mask.compare_exchange_weak(
                current, current & ~bit, std::memory_order_relaxed, std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}
#endif

ErrorInfo MakeError(ErrorCode code, const std::string& message, std::int64_t native_code = 0) {
    return ErrorInfo{code, native_code, message};
}

std::string Hex(const Digest& digest) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.resize(digest.size() * 2);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        out[i * 2] = digits[(digest[i] >> 4) & 0x0f];
        out[i * 2 + 1] = digits[digest[i] & 0x0f];
    }
    return out;
}

class Sha256 {
public:
    Sha256() = default;
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    ~Sha256() { Close(); }

    bool Init(std::int64_t& code) {
#ifdef _WIN32
        NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (status < 0) { code = static_cast<std::int64_t>(status); return false; }
        DWORD object_size = 0;
        DWORD returned = 0;
        status = BCryptGetProperty(algorithm_, BCRYPT_OBJECT_LENGTH,
                                   reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size),
                                   &returned, 0);
        if (status < 0) { code = static_cast<std::int64_t>(status); return false; }
        object_.resize(object_size);
        status = BCryptCreateHash(algorithm_, &hash_, object_.data(), object_size, nullptr, 0, 0);
        if (status < 0) { code = static_cast<std::int64_t>(status); return false; }
        return true;
#else
        context_ = EVP_MD_CTX_new();
        if (context_ == nullptr) { code = -1; return false; }
        if (EVP_DigestInit_ex(context_, EVP_sha256(), nullptr) != 1) { code = -1; return false; }
        return true;
#endif
    }

    bool Update(const std::uint8_t* data, std::size_t size, std::int64_t& code) {
#ifdef _WIN32
        while (size > 0) {
            const ULONG part = static_cast<ULONG>(std::min<std::size_t>(size, std::numeric_limits<ULONG>::max()));
            const NTSTATUS status = BCryptHashData(hash_, const_cast<PUCHAR>(data), part, 0);
            if (status < 0) { code = static_cast<std::int64_t>(status); return false; }
            data += part;
            size -= part;
        }
        return true;
#else
        if (EVP_DigestUpdate(context_, data, size) != 1) { code = -1; return false; }
        return true;
#endif
    }

    bool Finish(Digest& digest, std::int64_t& code) {
#ifdef _WIN32
        const NTSTATUS status = BCryptFinishHash(hash_, digest.data(), static_cast<ULONG>(digest.size()), 0);
        if (status < 0) { code = static_cast<std::int64_t>(status); return false; }
        return true;
#else
        unsigned int length = 0;
        if (EVP_DigestFinal_ex(context_, digest.data(), &length) != 1 || length != digest.size()) {
            code = -1;
            return false;
        }
        return true;
#endif
    }

private:
    void Close() noexcept {
#ifdef _WIN32
        if (hash_ != nullptr) { BCryptDestroyHash(hash_); hash_ = nullptr; }
        if (algorithm_ != nullptr) { BCryptCloseAlgorithmProvider(algorithm_, 0); algorithm_ = nullptr; }
#else
        if (context_ != nullptr) { EVP_MD_CTX_free(context_); context_ = nullptr; }
#endif
    }
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm_{nullptr};
    BCRYPT_HASH_HANDLE hash_{nullptr};
    std::vector<UCHAR> object_;
#else
    EVP_MD_CTX* context_{nullptr};
#endif
};

Result<Digest> HashBytes(const std::uint8_t* data, std::size_t size) {
    Sha256 hash;
    std::int64_t native = 0;
    if (!hash.Init(native) || !hash.Update(data, size, native)) {
        return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "SHA-256初期化/更新に失敗しました", native));
    }
    Digest digest{};
    if (!hash.Finish(digest, native)) {
        return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "SHA-256確定に失敗しました", native));
    }
    return Result<Digest>::Success(digest);
}

Result<Digest> HashFile(const fs::path& path, std::uint64_t max_bytes) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "ファイルを開けません: " + path.u8string()));
    Sha256 hash;
    std::int64_t native = 0;
    if (!hash.Init(native)) return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "SHA-256初期化に失敗しました", native));
    std::array<std::uint8_t, kIoChunk> buffer{};
    std::uint64_t total = 0;
    while (input) {
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const auto got = input.gcount();
        if (got < 0) return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "ファイル読取に失敗しました: " + path.u8string()));
        const auto amount = static_cast<std::size_t>(got);
        if (amount == 0) break;
        if (total > max_bytes || static_cast<std::uint64_t>(amount) > max_bytes - total) {
            return Result<Digest>::Failure(MakeError(ErrorCode::LimitExceeded, "ファイルサイズ上限を超えました: " + path.u8string()));
        }
        total += amount;
        if (!hash.Update(buffer.data(), amount, native)) {
            return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "SHA-256更新に失敗しました", native));
        }
    }
    if (!input.eof()) return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "ファイル読取に失敗しました: " + path.u8string()));
    Digest digest{};
    if (!hash.Finish(digest, native)) return Result<Digest>::Failure(MakeError(ErrorCode::IoError, "SHA-256確定に失敗しました", native));
    return Result<Digest>::Success(digest);
}

bool IsValidUtf8(std::string_view text) {
    std::size_t i = 0;
    while (i < text.size()) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c <= 0x7f) { ++i; continue; }
        std::size_t n = 0;
        std::uint32_t value = 0;
        if ((c & 0xe0) == 0xc0) { n = 2; value = c & 0x1f; }
        else if ((c & 0xf0) == 0xe0) { n = 3; value = c & 0x0f; }
        else if ((c & 0xf8) == 0xf0) { n = 4; value = c & 0x07; }
        else return false;
        if (i + n > text.size()) return false;
        for (std::size_t j = 1; j < n; ++j) {
            const auto next = static_cast<unsigned char>(text[i + j]);
            if ((next & 0xc0) != 0x80) return false;
            value = (value << 6) | (next & 0x3f);
        }
        if ((n == 2 && value < 0x80) || (n == 3 && value < 0x800) ||
            (n == 4 && value < 0x10000) || value > 0x10ffff ||
            (value >= 0xd800 && value <= 0xdfff)) return false;
        i += n;
    }
    return true;
}

bool DecodeUtf8CodePoint(std::string_view text, std::size_t& offset, std::uint32_t& codepoint) {
    if (offset >= text.size()) return false;
    const auto first = static_cast<unsigned char>(text[offset++]);
    if (first < 0x80) { codepoint = first; return true; }
    std::size_t count = 0;
    if ((first & 0xe0) == 0xc0) { count = 1; codepoint = first & 0x1f; }
    else if ((first & 0xf0) == 0xe0) { count = 2; codepoint = first & 0x0f; }
    else if ((first & 0xf8) == 0xf0) { count = 3; codepoint = first & 0x07; }
    else return false;
    if (offset + count > text.size()) return false;
    for (std::size_t i = 0; i < count; ++i) {
        const auto next = static_cast<unsigned char>(text[offset++]);
        if ((next & 0xc0) != 0x80) return false;
        codepoint = (codepoint << 6) | (next & 0x3f);
    }
    return true;
}

bool IsReservedWindowsName(const std::string& component) {
    std::string base = component.substr(0, component.find('.'));
    std::transform(base.begin(), base.end(), base.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    if (base == "CON" || base == "PRN" || base == "AUX" || base == "NUL") return true;
    if (base.size() == 4 && (base.rfind("COM", 0) == 0 || base.rfind("LPT", 0) == 0) &&
        base[3] >= '1' && base[3] <= '9') return true;
    if (base == "COM\xC2\xB9" || base == "COM\xC2\xB2" || base == "COM\xC2\xB3" ||
        base == "LPT\xC2\xB9" || base == "LPT\xC2\xB2" || base == "LPT\xC2\xB3") return true;
    return false;
}

bool IsSafeRelativePath(const std::string& value, std::uint32_t max_path_bytes) {
    if (value.empty() || value.size() > max_path_bytes || !IsValidUtf8(value)) return false;
    if (value.front() == '/' || value.find('\\') != std::string::npos || value.find(':') != std::string::npos) return false;
    if (value.find('\0') != std::string::npos) return false;
    std::size_t start = 0;
    while (start <= value.size()) {
        const std::size_t end = value.find('/', start);
        const std::size_t stop = (end == std::string::npos) ? value.size() : end;
        const std::string component = value.substr(start, stop - start);
        if (component.empty() || component == "." || component == ".." ||
            component.back() == '.' || component.back() == ' ' || IsReservedWindowsName(component)) return false;
        for (unsigned char c : component) {
            if (c < 0x20 || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*') return false;
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}

#ifdef _WIN32
using PathKey = std::wstring;
bool MakeWindowsPathKey(const std::string& value, PathKey& key) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return false;
    const int input_length = static_cast<int>(value.size());
    const int wide_length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), input_length, nullptr, 0);
    if (wide_length <= 0) return false;
    std::wstring wide(static_cast<std::size_t>(wide_length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), input_length, wide.data(), wide_length) != wide_length) return false;
    key = std::move(wide);
    return true;
}
struct PathKeyLess {
    bool operator()(const PathKey& left, const PathKey& right) const noexcept {
        const int result = CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                                                right.data(), static_cast<int>(right.size()), TRUE);
        if (result == CSTR_LESS_THAN) return true;
        if (result == CSTR_EQUAL || result == CSTR_GREATER_THAN) return false;
        return left < right;
    }
};
#else
using PathKey = std::wstring;
bool MakeWindowsPathKey(const std::string& value, PathKey& key) {
    static const std::locale unicode_locale = [] {
        try { return std::locale("C.UTF-8"); }
        catch (const std::runtime_error&) {
            try { return std::locale("C.utf8"); }
            catch (const std::runtime_error&) { return std::locale::classic(); }
        }
    }();
    const bool has_unicode_locale = unicode_locale.name() != "C";
    key.clear();
    std::size_t offset = 0;
    while (offset < value.size()) {
        std::uint32_t codepoint = 0;
        if (!DecodeUtf8CodePoint(value, offset, codepoint)) return false;
        if (codepoint > static_cast<std::uint32_t>(std::numeric_limits<wchar_t>::max())) return false;
        if (codepoint < 0x80) {
            if (codepoint >= 'a' && codepoint <= 'z') codepoint -= 'a' - 'A';
            key.push_back(static_cast<wchar_t>(codepoint));
        } else {
            if (!has_unicode_locale) return false;
            const auto& facet = std::use_facet<std::ctype<wchar_t>>(unicode_locale);
            key.push_back(facet.toupper(static_cast<wchar_t>(codepoint)));
        }
    }
    return true;
}
struct PathKeyLess {
    bool operator()(const PathKey& left, const PathKey& right) const noexcept { return left < right; }
};
#endif

std::string JsonEscape(std::string_view value) {
    std::ostringstream out;
    for (unsigned char c : value) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) {
                out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<unsigned int>(c) << std::dec;
            } else out << static_cast<char>(c);
        }
    }
    return out.str();
}

std::string UtcNow() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t time = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &time);
#else
    gmtime_r(&time, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

struct Entry {
    std::string path;
    fs::path source;
    std::uint64_t size{0};
    bool directory{false};
    Digest digest{};
    std::string inline_data;
};

Digest EmptyDigest() {
    auto result = HashBytes(nullptr, 0);
    return result.ok ? result.value : Digest{};
}

bool HasReparsePoint(const fs::path& path) {
#ifdef _WIN32
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    return ec || fs::is_symlink(status);
#endif
}

std::string ToUtf8(const fs::path& path) {
    return path.generic_u8string();
}

std::string FormatManifest(const PackOptions& options, const std::vector<Entry>& entries) {
    const std::string format = options.kind == ArchiveKind::State ? "sbxstate" : "sbxbase";
    std::ostringstream out;
    out << "{\"format\":\"" << format << "\",\"format_version\":" << kFormatVersion
        << ",\"created_utc\":\"" << UtcNow() << "\",\"box_name\":\"" << JsonEscape(options.box_name)
        << "\",\"app_name\":\"" << JsonEscape(options.app_name)
        << "\",\"baseline_name\":\"" << JsonEscape(options.baseline_name)
        << "\",\"baseline_memo\":\"" << JsonEscape(options.baseline_memo)
        << "\",\"sandboxie_version\":\"" << JsonEscape(options.sandboxie_version)
        << "\",\"boot_id\":\"" << JsonEscape(options.boot_id)
        << "\",\"os_build\":\"" << JsonEscape(options.os_build)
        << "\",\"bitness\":\"" << JsonEscape(options.bitness) << "\",\"entries\":[";
    bool first = true;
    Entry target;
    target.path = "target.json";
    target.inline_data = options.target_json;
    const auto target_digest = HashBytes(reinterpret_cast<const std::uint8_t*>(target.inline_data.data()), target.inline_data.size());
    target.digest = target_digest.ok ? target_digest.value : Digest{};
    target.size = target.inline_data.size();
    auto emit = [&out, &first](const Entry& entry) {
        if (!first) out << ',';
        first = false;
        out << "{\"path\":\"" << JsonEscape(entry.path) << "\",\"type\":\""
            << (entry.directory ? "directory" : "file") << "\",\"size\":" << entry.size
            << ",\"sha256\":\"" << Hex(entry.digest) << "\"}";
    };
    emit(target);
    for (const auto& entry : entries) emit(entry);
    out << "]}";
    return out.str();
}

class ZstdWriter {
public:
    ZstdWriter(std::ostream& output, int level) : output_(output), context_(ZSTD_createCStream()) {
        if (context_ == nullptr) { error_ = "Zstandard圧縮コンテキストを作成できません"; return; }
        size_t rc = ZSTD_CCtx_setParameter(context_, ZSTD_c_compressionLevel, level);
        if (ZSTD_isError(rc)) { error_ = ZSTD_getErrorName(rc); return; }
        rc = ZSTD_CCtx_setParameter(context_, ZSTD_c_checksumFlag, 1);
        if (ZSTD_isError(rc)) { error_ = ZSTD_getErrorName(rc); return; }
        rc = ZSTD_CCtx_setParameter(context_, ZSTD_c_contentSizeFlag, 0);
        if (ZSTD_isError(rc)) { error_ = ZSTD_getErrorName(rc); return; }
        rc = ZSTD_initCStream(context_, level);
        if (ZSTD_isError(rc)) { error_ = ZSTD_getErrorName(rc); return; }
        buffer_.resize(ZSTD_CStreamOutSize());
        ready_ = true;
    }
    ~ZstdWriter() { if (context_ != nullptr) ZSTD_freeCStream(context_); }
    bool Ready() const noexcept { return ready_; }
    const std::string& Error() const noexcept { return error_; }

    bool Write(const void* data, std::size_t size) {
        if (!ready_) return false;
        ZSTD_inBuffer input{data, size, 0};
        while (input.pos < input.size) {
            ZSTD_outBuffer output{buffer_.data(), buffer_.size(), 0};
            const size_t rc = ZSTD_compressStream2(context_, &output, &input, ZSTD_e_continue);
            if (ZSTD_isError(rc)) { error_ = ZSTD_getErrorName(rc); return false; }
            if (!Flush(output.pos)) return false;
        }
        return true;
    }

    bool Finish() {
        if (!ready_) return false;
        ZSTD_inBuffer input{nullptr, 0, 0};
        size_t remaining = 1;
        while (remaining != 0) {
            ZSTD_outBuffer output{buffer_.data(), buffer_.size(), 0};
            remaining = ZSTD_compressStream2(context_, &output, &input, ZSTD_e_end);
            if (ZSTD_isError(remaining)) { error_ = ZSTD_getErrorName(remaining); return false; }
            if (!Flush(output.pos)) return false;
        }
        return true;
    }
private:
    bool Flush(std::size_t size) {
        if (size == 0) return true;
        output_.write(reinterpret_cast<const char*>(buffer_.data()), static_cast<std::streamsize>(size));
        if (!output_) { error_ = "圧縮アーカイブへの書き込みに失敗しました"; return false; }
        return true;
    }
    std::ostream& output_;
    ZSTD_CStream* context_{nullptr};
    std::vector<char> buffer_;
    std::string error_;
    bool ready_{false};
};

class ZstdReader {
public:
    explicit ZstdReader(const fs::path& path) : input_(path, std::ios::binary), context_(ZSTD_createDStream()) {
        if (!input_) { error_ = "アーカイブを開けません: " + path.u8string(); return; }
        if (context_ == nullptr) { error_ = "Zstandard展開コンテキストを作成できません"; return; }
        const size_t rc = ZSTD_initDStream(context_);
        if (ZSTD_isError(rc)) { error_ = ZSTD_getErrorName(rc); return; }
        input_buffer_.resize(ZSTD_DStreamInSize());
        output_buffer_.resize(ZSTD_DStreamOutSize());
        ready_ = true;
    }
    ~ZstdReader() { if (context_ != nullptr) ZSTD_freeDStream(context_); }
    bool Ready() const noexcept { return ready_; }
    const std::string& Error() const noexcept { return error_; }

    Result<void> ReadExact(std::uint8_t* destination, std::size_t size) {
        std::size_t copied = 0;
        while (copied < size) {
            if (output_pos_ == output_size_) {
                auto fill = Fill();
                if (!fill.ok) return fill;
                if (output_pos_ == output_size_) {
                    return Result<void>::Failure(MakeError(ErrorCode::DecompressionError, "圧縮フレームが途中で終了しました"));
                }
            }
            const std::size_t amount = std::min(size - copied, output_size_ - output_pos_);
            std::memcpy(destination + copied, output_buffer_.data() + output_pos_, amount);
            copied += amount;
            output_pos_ += amount;
        }
        return Result<void>::Success();
    }

    Result<bool> HasMoreUncompressed() {
        if (output_pos_ < output_size_) return Result<bool>::Success(true);
        auto fill = Fill();
        if (!fill.ok) return Result<bool>::Failure(fill.error);
        return Result<bool>::Success(output_pos_ < output_size_);
    }

    Result<void> EnsureCleanEnd() {
        auto more = HasMoreUncompressed();
        if (!more.ok) return Result<void>::Failure(more.error);
        if (more.value) return Result<void>::Failure(MakeError(ErrorCode::InvalidArchive, "終了マーカーの後に余分なデータがあります"));
        if (!frame_ended_) return Result<void>::Failure(MakeError(ErrorCode::DecompressionError, "Zstandardフレームが完了していません"));
        if (input_pos_ < input_size_) return Result<void>::Failure(MakeError(ErrorCode::InvalidArchive, "圧縮フレームの後ろにデータがあります"));
        char trailing = 0;
        input_.read(&trailing, 1);
        if (input_.gcount() != 0) return Result<void>::Failure(MakeError(ErrorCode::InvalidArchive, "圧縮フレームの後ろにデータがあります"));
        if (!input_.eof()) return Result<void>::Failure(MakeError(ErrorCode::IoError, "アーカイブ末尾の確認に失敗しました"));
        return Result<void>::Success();
    }

private:
    Result<void> Fill() {
        output_pos_ = 0;
        output_size_ = 0;
        while (output_size_ == 0 && !frame_ended_) {
            if (input_pos_ == input_size_) {
                input_.read(reinterpret_cast<char*>(input_buffer_.data()), static_cast<std::streamsize>(input_buffer_.size()));
                const auto got = input_.gcount();
                if (got <= 0) return Result<void>::Failure(MakeError(ErrorCode::DecompressionError, "圧縮データが途中で終わりました"));
                input_pos_ = 0;
                input_size_ = static_cast<std::size_t>(got);
            }
            ZSTD_inBuffer input{input_buffer_.data(), input_size_, input_pos_};
            ZSTD_outBuffer output{output_buffer_.data(), output_buffer_.size(), 0};
            const size_t rc = ZSTD_decompressStream(context_, &output, &input);
            input_pos_ = input.pos;
            output_size_ = output.pos;
            if (ZSTD_isError(rc)) return Result<void>::Failure(MakeError(ErrorCode::DecompressionError, ZSTD_getErrorName(rc)));
            if (rc == 0) frame_ended_ = true;
            if (output_size_ == 0 && !frame_ended_ && input_pos_ == input_size_ && input_.eof()) {
                return Result<void>::Failure(MakeError(ErrorCode::DecompressionError, "圧縮フレームが途中で終わりました"));
            }
        }
        return Result<void>::Success();
    }
    std::ifstream input_;
    ZSTD_DStream* context_{nullptr};
    std::vector<std::uint8_t> input_buffer_;
    std::vector<std::uint8_t> output_buffer_;
    std::size_t input_pos_{0};
    std::size_t input_size_{0};
    std::size_t output_pos_{0};
    std::size_t output_size_{0};
    std::string error_;
    bool ready_{false};
    bool frame_ended_{false};
};

void PutU32(std::uint8_t* out, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xff);
}
void PutU64(std::uint8_t* out, std::uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xff);
}
std::uint32_t GetU32(const std::uint8_t* in) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= static_cast<std::uint32_t>(in[i]) << (8 * i);
    return value;
}
std::uint64_t GetU64(const std::uint8_t* in) {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(in[i]) << (8 * i);
    return value;
}

bool WriteRecordHeader(ZstdWriter& writer, std::uint8_t kind, const Entry& entry) {
    if (entry.path.size() > std::numeric_limits<std::uint32_t>::max()) return false;
    std::array<std::uint8_t, 13> fixed{};
    fixed[0] = kind;
    PutU32(fixed.data() + 1, static_cast<std::uint32_t>(entry.path.size()));
    PutU64(fixed.data() + 5, entry.size);
    return writer.Write(fixed.data(), fixed.size()) && writer.Write(entry.digest.data(), entry.digest.size()) &&
           writer.Write(entry.path.data(), entry.path.size());
}

std::string RandomSuffix() {
    static std::mt19937_64 generator(std::random_device{}());
    static std::mutex generator_mutex;
    const std::lock_guard<std::mutex> lock(generator_mutex);
    std::ostringstream out;
    out << ".sbxstate-tmp-" << std::hex << generator();
    return out.str();
}

std::string RandomToken() {
    constexpr std::string_view marker = ".sbxstate-tmp-";
    const std::string suffix = RandomSuffix();
    return suffix.size() >= marker.size() ? suffix.substr(marker.size()) : suffix;
}

class BaselineStoreLock {
public:
    BaselineStoreLock() = default;
    BaselineStoreLock(const BaselineStoreLock&) = delete;
    BaselineStoreLock& operator=(const BaselineStoreLock&) = delete;
    ~BaselineStoreLock() { Release(); }

    bool Acquire(const fs::path& lock_path, std::error_code& ec) {
        ec.clear();
#ifdef _WIN32
        handle_ = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
            return false;
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(handle_, &info)) {
            ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
            Release();
            return false;
        }
        if ((info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
            ec = std::make_error_code(std::errc::invalid_argument);
            Release();
            return false;
        }
        if (!LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                        MAXDWORD, MAXDWORD, &overlapped_)) {
            ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
            Release();
            return false;
        }
        locked_ = true;
#else
        fd_ = ::open(lock_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd_ < 0) {
            ec = std::error_code(errno, std::generic_category());
            return false;
        }
        struct stat info{};
        if (::fstat(fd_, &info) != 0) {
            ec = std::error_code(errno, std::generic_category());
            Release();
            return false;
        }
        if (!S_ISREG(info.st_mode)) {
            ec = std::make_error_code(std::errc::invalid_argument);
            Release();
            return false;
        }
        if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
            ec = std::error_code(errno, std::generic_category());
            Release();
            return false;
        }
        locked_ = true;
#endif
        return true;
    }

private:
    void Release() noexcept {
#ifdef _WIN32
        if (handle_ != INVALID_HANDLE_VALUE) {
            if (locked_) UnlockFileEx(handle_, 0, MAXDWORD, MAXDWORD, &overlapped_);
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
#else
        if (fd_ >= 0) {
            if (locked_) ::flock(fd_, LOCK_UN);
            ::close(fd_);
            fd_ = -1;
        }
#endif
        locked_ = false;
    }

#ifdef _WIN32
    HANDLE handle_{INVALID_HANDLE_VALUE};
    OVERLAPPED overlapped_{};
#else
    int fd_{-1};
#endif
    bool locked_{false};
};

class ExclusiveFileBuffer final : public std::streambuf {
public:
    ExclusiveFileBuffer() = default;
    ExclusiveFileBuffer(const ExclusiveFileBuffer&) = delete;
    ExclusiveFileBuffer& operator=(const ExclusiveFileBuffer&) = delete;
    ~ExclusiveFileBuffer() override { Close(); }

    bool Open(const fs::path& path, std::error_code& ec) {
#ifdef _WIN32
        const HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD error = GetLastError();
            if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) ec = std::make_error_code(std::errc::file_exists);
            else ec = std::error_code(static_cast<int>(error), std::system_category());
            return false;
        }
        fd_ = ::_open_osfhandle(reinterpret_cast<std::intptr_t>(handle), _O_WRONLY | _O_BINARY);
        if (fd_ < 0) {
            const int error = errno;
            CloseHandle(handle);
            ec = std::error_code(error, std::generic_category());
            return false;
        }
#else
        int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#endif
        fd_ = ::open(path.c_str(), flags, 0600);
#endif
        if (fd_ < 0) {
            ec = std::error_code(errno, std::generic_category());
            return false;
        }
        ec.clear();
        return true;
    }

    bool Close() noexcept {
        if (fd_ < 0) return true;
        const int fd = std::exchange(fd_, -1);
#ifdef _WIN32
        return ::_close(fd) == 0;
#else
        return ::close(fd) == 0;
#endif
    }

protected:
    std::streamsize xsputn(const char* data, std::streamsize count) override {
        if (fd_ < 0 || count <= 0) return 0;
        const std::streamsize requested = count;
        while (count > 0) {
#ifdef _WIN32
            const unsigned int chunk = static_cast<unsigned int>(std::min<std::streamsize>(count, std::numeric_limits<int>::max()));
            const int written = ::_write(fd_, data, chunk);
#else
            const ssize_t written = ::write(fd_, data, static_cast<std::size_t>(count));
#endif
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) return requested - count;
            data += written;
            count -= static_cast<std::streamsize>(written);
        }
        return requested;
    }

    int_type overflow(int_type ch) override {
        if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
        const char value = traits_type::to_char_type(ch);
        return xsputn(&value, 1) == 1 ? ch : traits_type::eof();
    }

    int sync() override {
        if (fd_ < 0) return -1;
#ifdef _WIN32
        return ::_commit(fd_) == 0 ? 0 : -1;
#else
        return ::fsync(fd_) == 0 ? 0 : -1;
#endif
    }

private:
    int fd_{-1};
};

class ExclusiveOutputFile {
public:
    ExclusiveOutputFile() : stream_(&buffer_) {}
    ExclusiveOutputFile(const ExclusiveOutputFile&) = delete;
    ExclusiveOutputFile& operator=(const ExclusiveOutputFile&) = delete;

    bool Open(const fs::path& path, std::error_code& ec) { return buffer_.Open(path, ec); }
    std::ostream& Stream() noexcept { return stream_; }
    bool Close() {
        stream_.flush();
        const bool flush_ok = static_cast<bool>(stream_);
        const bool close_ok = buffer_.Close();
        if (!close_ok) stream_.setstate(std::ios::badbit);
        return flush_ok && close_ok;
    }

private:
    ExclusiveFileBuffer buffer_;
    std::ostream stream_;
};

bool CreatePrivateDirectory(const fs::path& path, std::error_code& ec) {
#ifdef _WIN32
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr)) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    attributes.bInheritHandle = FALSE;
    const BOOL created = CreateDirectoryW(path.c_str(), &attributes);
    const DWORD error = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (!created) {
        if (error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS) ec = std::make_error_code(std::errc::file_exists);
        else ec = std::error_code(static_cast<int>(error), std::system_category());
        return false;
    }
    ec.clear();
    return true;
#else
    if (::mkdir(path.c_str(), 0700) != 0) {
        ec = std::error_code(errno, std::generic_category());
        return false;
    }
    ec.clear();
    return true;
#endif
}

bool ApplyRestoreRootSecurity(const fs::path& path, const fs::path& security_template, std::error_code& ec) {
#ifdef _WIN32
    // Keep the extracted tree private until it has been atomically published.
    // Then apply the old root DACL with the inheritance-aware API so inheritable
    // ACEs are propagated to the restored children as well.
    DWORD descriptor_size = 0;
    if (!GetFileSecurityW(security_template.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &descriptor_size) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    if (descriptor_size == 0) {
        ec = std::make_error_code(std::errc::permission_denied);
        return false;
    }
    std::vector<std::uint8_t> descriptor(descriptor_size);
    if (!GetFileSecurityW(security_template.c_str(), DACL_SECURITY_INFORMATION,
                          reinterpret_cast<PSECURITY_DESCRIPTOR>(descriptor.data()), descriptor_size,
                          &descriptor_size)) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(reinterpret_cast<PSECURITY_DESCRIPTOR>(descriptor.data()),
                                   &dacl_present, &dacl, &dacl_defaulted) || !dacl_present || dacl == nullptr) {
        ec = std::make_error_code(std::errc::permission_denied);
        return false;
    }
    (void)dacl_defaulted;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(reinterpret_cast<PSECURITY_DESCRIPTOR>(descriptor.data()), &control, &revision)) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    SECURITY_INFORMATION security_information = DACL_SECURITY_INFORMATION;
    security_information |= (control & SE_DACL_PROTECTED) != 0
        ? PROTECTED_DACL_SECURITY_INFORMATION
        : UNPROTECTED_DACL_SECURITY_INFORMATION;
    std::wstring object_name = path.native();
    const DWORD set_error = SetNamedSecurityInfoW(
        object_name.data(), SE_FILE_OBJECT, security_information,
        nullptr, nullptr, dacl, nullptr);
    if (set_error != ERROR_SUCCESS) {
        ec = std::error_code(static_cast<int>(set_error), std::system_category());
        return false;
    }
    DWORD applied_size = 0;
    if (!GetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &applied_size) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    if (applied_size == 0) {
        ec = std::make_error_code(std::errc::permission_denied);
        return false;
    }
    std::vector<std::uint8_t> applied_descriptor(applied_size);
    if (!GetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION,
                          reinterpret_cast<PSECURITY_DESCRIPTOR>(applied_descriptor.data()),
                          applied_size, &applied_size)) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL applied_control = 0;
    DWORD applied_revision = 0;
    if (!GetSecurityDescriptorControl(reinterpret_cast<PSECURITY_DESCRIPTOR>(applied_descriptor.data()),
                                      &applied_control, &applied_revision)) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    if ((applied_control & SE_DACL_PROTECTED) != (control & SE_DACL_PROTECTED)) {
        ec = std::error_code(static_cast<int>(ERROR_INVALID_DATA), std::system_category());
        return false;
    }
    ec.clear();
    (void)revision;
    (void)applied_revision;
    return true;
#else
    struct stat template_status{};
    if (::stat(security_template.c_str(), &template_status) != 0) {
        ec = std::error_code(errno, std::generic_category());
        return false;
    }
    if (!S_ISDIR(template_status.st_mode)) {
        ec = std::make_error_code(std::errc::not_a_directory);
        return false;
    }
    const mode_t mode = static_cast<mode_t>(template_status.st_mode & 0777);
    if (::chmod(path.c_str(), mode) != 0) {
        ec = std::error_code(errno, std::generic_category());
        return false;
    }
    ec.clear();
    return true;
#endif
}

bool IsMissingPathError(const std::error_code& ec) {
    if (ec == std::errc::no_such_file_or_directory) return true;
#ifdef _WIN32
    return ec == std::error_code(ERROR_FILE_NOT_FOUND, std::system_category()) ||
           ec == std::error_code(ERROR_PATH_NOT_FOUND, std::system_category());
#else
    return ec == std::errc::no_such_file_or_directory;
#endif
}

bool AtomicRenameNoReplace(const fs::path& from, const fs::path& to, std::error_code& ec) {
#ifdef _WIN32
    if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH) != 0) { ec.clear(); return true; }
    ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
    return false;
#elif defined(__linux__) && defined(SYS_renameat2)
    if (syscall(SYS_renameat2, AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE) == 0) { ec.clear(); return true; }
    ec = std::error_code(errno, std::generic_category());
    return false;
#else
    ec = std::make_error_code(std::errc::operation_not_supported);
    return false;
#endif
}

bool IsRegistryHiveEntryName(const std::string& name) {
    auto lower_ascii = [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    };
    std::string lowered;
    lowered.reserve(name.size());
    for (const char c : name) lowered.push_back(lower_ascii(c));
    return lowered == "reghive" || lowered.rfind("reghive.log", 0) == 0;
}

std::string LowerAscii(std::string value) {
    for (char& c : value) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return value;
}

#ifdef _WIN32
Result<fs::path> CanonicalizeWindowsDirectoryPath(const fs::path& path, const std::string& label) {
    HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        return Result<fs::path>::Failure(MakeError(ErrorCode::IoError, label + "をhandleから正規化できません", error));
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info)) {
        const DWORD error = GetLastError();
        CloseHandle(handle);
        return Result<fs::path>::Failure(MakeError(ErrorCode::IoError, label + "のhandle情報を取得できません", error));
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(handle);
        return Result<fs::path>::Failure(MakeError(ErrorCode::UnsafePath, label + "は通常のディレクトリではありません"));
    }
    constexpr DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    const DWORD required = GetFinalPathNameByHandleW(handle, nullptr, 0, flags);
    if (required == 0) {
        const DWORD error = GetLastError();
        CloseHandle(handle);
        return Result<fs::path>::Failure(MakeError(ErrorCode::IoError, label + "の最終パスを取得できません", error));
    }
    std::wstring final_path(static_cast<std::size_t>(required), L'\0');
    const DWORD written = GetFinalPathNameByHandleW(handle, final_path.data(), required, flags);
    const DWORD final_error = written == 0 ? GetLastError() : ERROR_SUCCESS;
    CloseHandle(handle);
    if (written == 0 || written >= required) {
        return Result<fs::path>::Failure(MakeError(ErrorCode::IoError, label + "の最終パスを読み取れません", final_error));
    }
    final_path.resize(static_cast<std::size_t>(written));
    const std::wstring unc_prefix = L"\\\\?\\UNC\\";
    if (final_path.rfind(unc_prefix, 0) == 0 && final_path.size() < MAX_PATH) {
        final_path = L"\\\\" + final_path.substr(unc_prefix.size());
    } else if (final_path.rfind(L"\\\\?\\", 0) == 0 && final_path.size() >= 6 &&
               final_path[5] == L':' && final_path.size() < MAX_PATH) {
        final_path.erase(0, 4);
    }
    return Result<fs::path>::Success(fs::path(final_path).lexically_normal());
}
#endif

Result<fs::path> ValidateExistingDirectoryPath(const std::string& supplied, const std::string& label) {
    if (supplied.empty()) {
        return Result<fs::path>::Failure(MakeError(ErrorCode::InvalidArgument, label + "を指定してください"));
    }
    std::error_code ec;
    fs::path path = fs::absolute(fs::u8path(supplied), ec);
    if (ec) return Result<fs::path>::Failure(MakeError(ErrorCode::InvalidArgument, label + "を絶対パスにできません: " + ec.message(), ec.value()));
    path = path.lexically_normal();
    if (path.root_path().empty() || path.filename().empty() || path.parent_path() == path.root_path()) {
        return Result<fs::path>::Failure(MakeError(ErrorCode::UnsafePath, label + "にファイルシステム直下またはルート自体は指定できません"));
    }

    fs::path current = path.root_path();
    for (const auto& component : path.relative_path()) {
        current /= component;
        std::error_code status_ec;
        const auto status = fs::symlink_status(current, status_ec);
        if (status_ec || status.type() == fs::file_type::not_found) {
            return Result<fs::path>::Failure(MakeError(ErrorCode::InvalidArgument, label + "または親ディレクトリを確認できません: " + current.u8string(), status_ec.value()));
        }
        if (HasReparsePoint(current)) {
            return Result<fs::path>::Failure(MakeError(ErrorCode::UnsafePath, label + "へのsymlink/reparse point経由のアクセスは拒否しました: " + current.u8string()));
        }
        if (!fs::is_directory(status)) {
            return Result<fs::path>::Failure(MakeError(ErrorCode::InvalidArgument, label + "の各パス要素は通常のディレクトリである必要があります: " + current.u8string()));
        }
    }
#ifdef _WIN32
    auto canonical = CanonicalizeWindowsDirectoryPath(path, label);
    if (!canonical.ok) return canonical;
    path = std::move(canonical.value);
#endif
    return Result<fs::path>::Success(std::move(path));
}

Result<std::vector<fs::path>> EnumerateRegistryHiveFiles(const fs::path& directory,
                                                         bool reject_other_entries,
                                                         std::uint64_t max_bytes,
                                                         std::uint64_t& total_bytes) {
    std::vector<fs::path> files;
    std::set<std::string> folded_names;
    total_bytes = 0;
    std::error_code ec;
    fs::directory_iterator iterator(directory, ec);
    const fs::directory_iterator end;
    if (ec) return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::IoError, "レジストリ用バックアップフォルダーを列挙できません: " + ec.message(), ec.value()));
    for (; iterator != end; iterator.increment(ec)) {
        if (ec) return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::IoError, "レジストリ用バックアップフォルダーの列挙中に失敗しました: " + ec.message(), ec.value()));
        const fs::path entry_path = iterator->path();
        const std::string name = entry_path.filename().u8string();
        const bool is_hive = IsRegistryHiveEntryName(name);
        if (!is_hive) {
            if (reject_other_entries) {
                return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::UnsafePath, "レジストリバックアップに許可されない項目があります: " + entry_path.u8string()));
            }
            continue;
        }
        if (!folded_names.insert(LowerAscii(name)).second) {
            return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::UnsafePath, "Windows互換で同名となるRegHive項目が複数あります: " + name));
        }
        if (HasReparsePoint(entry_path)) {
            return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::UnsafePath, "RegHive項目のsymlink/reparse pointは拒否しました: " + entry_path.u8string()));
        }
        std::error_code status_ec;
        const auto status = fs::symlink_status(entry_path, status_ec);
        if (status_ec || !fs::is_regular_file(status)) {
            return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::UnsafePath, "RegHive項目は通常ファイルである必要があります: " + entry_path.u8string(), status_ec.value()));
        }
        const std::uintmax_t file_size = fs::file_size(entry_path, status_ec);
        if (status_ec) return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::IoError, "RegHive項目のサイズを確認できません: " + entry_path.u8string(), status_ec.value()));
        if (file_size > max_bytes || static_cast<std::uint64_t>(file_size) > max_bytes - total_bytes) {
            return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::LimitExceeded, "RegHive一式が設定したサイズ上限を超えます"));
        }
        total_bytes += static_cast<std::uint64_t>(file_size);
        files.push_back(entry_path);
    }
    if (ec) return Result<std::vector<fs::path>>::Failure(MakeError(ErrorCode::IoError, "レジストリ用バックアップフォルダーの列挙中に失敗しました: " + ec.message(), ec.value()));
    std::sort(files.begin(), files.end(), [](const fs::path& a, const fs::path& b) {
        return LowerAscii(a.filename().u8string()) < LowerAscii(b.filename().u8string());
    });
    return Result<std::vector<fs::path>>::Success(std::move(files));
}

bool IsAlreadyExistsError(const std::error_code& ec) {
    if (ec == std::errc::file_exists) return true;
#ifdef _WIN32
    return ec == std::error_code(ERROR_ALREADY_EXISTS, std::system_category()) ||
           ec == std::error_code(ERROR_FILE_EXISTS, std::system_category());
#else
    return false;
#endif
}

bool MoveWithRetry(const fs::path& from, const fs::path& to,
                   std::chrono::steady_clock::time_point deadline, std::error_code& ec) {
    do {
        if (AtomicRenameNoReplace(from, to, ec)) return true;
        if (IsAlreadyExistsError(ec)) return false;
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    } while (true);
}

std::string RegistryBackupPrefix(const fs::path& box_directory) {
    return box_directory.filename().u8string() + ".sbxbak-registry";
}

Result<void> CheckRegistryMaintenancePreconditions(const RegistryMaintenanceOptions& options) {
    if (!options.confirm_all_box_processes_stopped || !options.confirm_registry_hives_unloaded) {
        return Result<void>::Failure(MakeError(
            ErrorCode::RestorePreconditionFailed,
            "適用前にボックス内の全プロセス停止とRegHive/RegHive.LOG*のアンロードを確認してください"));
    }
    if (options.max_registry_bytes == 0 || options.minimum_free_space_bytes == 0) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "レジストリのサイズ上限と空き容量下限は正数で指定してください"));
    }
    return Result<void>::Success();
}

Result<void> CheckMinimumFreeSpace(const fs::path& parent, std::uint64_t minimum_bytes) {
    std::error_code ec;
    const auto space = fs::space(parent, ec);
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "バックアップ先の空き容量を確認できません: " + ec.message(), ec.value()));
    if (space.available < minimum_bytes) {
        return Result<void>::Failure(MakeError(ErrorCode::InsufficientSpace, "バックアップ先の空き容量が最低予約量を下回っています"));
    }
    return Result<void>::Success();
}

Result<void> CheckRegistryBackupGenerationLimit(const fs::path& box_directory,
                                                 std::uint32_t max_generations) {
    if (max_generations == 0) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "バックアップ世代上限は1以上にしてください"));
    }
    const fs::path parent = box_directory.parent_path();
    const std::string prefix = RegistryBackupPrefix(box_directory);
    std::uint32_t count = 0;
    std::error_code ec;
    fs::directory_iterator iterator(parent, ec);
    const fs::directory_iterator end;
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "バックアップ世代を列挙できません: " + ec.message(), ec.value()));
    for (; iterator != end; iterator.increment(ec)) {
        if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "バックアップ世代の列挙中に失敗しました: " + ec.message(), ec.value()));
        const fs::path entry = iterator->path();
        const std::string name = entry.filename().u8string();
        if (LowerAscii(name).rfind(LowerAscii(prefix), 0) != 0) continue;
        if (HasReparsePoint(entry)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存のレジストリバックアップ候補がsymlink/reparse pointです: " + entry.u8string()));
        }
        std::error_code status_ec;
        const auto status = fs::symlink_status(entry, status_ec);
        if (status_ec || !fs::is_directory(status)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存のレジストリバックアップ候補が通常のディレクトリではありません: " + entry.u8string(), status_ec.value()));
        }
        if (count == std::numeric_limits<std::uint32_t>::max()) {
            return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "レジストリバックアップ世代数が上限を超えています"));
        }
        ++count;
    }
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "バックアップ世代の列挙中に失敗しました: " + ec.message(), ec.value()));
    if (count >= max_generations) {
        return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "レジストリバックアップ世代上限に達しました。既存世代を手動整理してください"));
    }
    return Result<void>::Success();
}

Result<void> CheckTierABackupGenerationLimit(const fs::path& box_directory,
                                             std::uint32_t max_generations) {
    if (max_generations == 0) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "直前バックアップ世代上限は1以上にしてください"));
    }
    const std::string prefix = LowerAscii(box_directory.filename().u8string() + ".sbxbak");
    std::uint32_t count = 0;
    std::error_code ec;
    fs::directory_iterator iterator(box_directory.parent_path(), ec);
    const fs::directory_iterator end;
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "直前バックアップ世代を列挙できません: " + ec.message(), ec.value()));
    for (; iterator != end; iterator.increment(ec)) {
        if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "直前バックアップ世代の列挙中に失敗しました: " + ec.message(), ec.value()));
        const fs::path entry = iterator->path();
        if (LowerAscii(entry.filename().u8string()).rfind(prefix, 0) != 0) continue;
        if (HasReparsePoint(entry)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存の直前バックアップ候補がsymlink/reparse pointです: " + entry.u8string()));
        }
        std::error_code status_ec;
        const auto status = fs::symlink_status(entry, status_ec);
        if (status_ec || !fs::is_directory(status)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存の直前バックアップ候補が通常のディレクトリではありません: " + entry.u8string(), status_ec.value()));
        }
        if (count == std::numeric_limits<std::uint32_t>::max()) {
            return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "直前バックアップ世代数が上限を超えています"));
        }
        ++count;
    }
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "直前バックアップ世代の列挙中に失敗しました: " + ec.message(), ec.value()));
    if (count >= max_generations) {
        return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "直前バックアップ世代上限に達しました。既存世代は自動削除しません"));
    }
    return Result<void>::Success();
}

std::string BaselineIdentityKey(const fs::path& box_directory) {
    const fs::path normalized = box_directory.lexically_normal();
#ifdef _WIN32
    const std::wstring path = normalized.native();
    if (path.empty() || path.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return {};
    const int path_length = static_cast<int>(path.size());
    const int folded_length = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE,
                                             path.data(), path_length, nullptr, 0, nullptr, nullptr, 0);
    if (folded_length <= 0) return {};
    std::wstring folded(static_cast<std::size_t>(folded_length), L'\0');
    if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, path.data(), path_length,
                      folded.data(), folded_length, nullptr, nullptr, 0) != folded_length) return {};
    const int utf8_length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, folded.data(), folded_length,
                                                 nullptr, 0, nullptr, nullptr);
    if (utf8_length <= 0) return {};
    std::string identity(static_cast<std::size_t>(utf8_length), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, folded.data(), folded_length,
                            identity.data(), utf8_length, nullptr, nullptr) != utf8_length) return {};
    return identity;
#else
    return normalized.generic_u8string();
#endif
}

std::string BaselineGenerationPrefix(const fs::path& box_directory) {
    const std::string identity = BaselineIdentityKey(box_directory);
    if (identity.empty()) return {};
    auto digest = HashBytes(reinterpret_cast<const std::uint8_t*>(identity.data()), identity.size());
    return digest.ok ? "box-" + Hex(digest.value) + ".baseline-" : std::string{};
}

Result<void> CheckBaselineGenerationLimit(const fs::path& box_directory,
                                          const fs::path& store_directory,
                                          std::uint32_t max_generations) {
    if (max_generations == 0) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "ベースライン世代上限は1以上にしてください"));
    }
    const std::string prefix = LowerAscii(BaselineGenerationPrefix(box_directory));
    if (prefix.empty()) return Result<void>::Failure(MakeError(ErrorCode::IntegrityError, "ボックスパスの識別子を作成できません"));
    std::uint32_t count = 0;
    std::error_code ec;
    fs::directory_iterator iterator(store_directory, ec);
    const fs::directory_iterator end;
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "ベースライン世代を列挙できません: " + ec.message(), ec.value()));
    for (; iterator != end; iterator.increment(ec)) {
        if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "ベースライン世代の列挙中に失敗しました: " + ec.message(), ec.value()));
        const fs::path entry = iterator->path();
        const std::string name = LowerAscii(entry.filename().u8string());
        if (name.rfind(prefix, 0) != 0 || LowerAscii(entry.extension().u8string()) != ".sbxbase") continue;
        if (HasReparsePoint(entry)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存のベースライン候補がsymlink/reparse pointです: " + entry.u8string()));
        }
        std::error_code status_ec;
        const auto status = fs::symlink_status(entry, status_ec);
        if (status_ec || !fs::is_regular_file(status)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存のベースライン候補が通常ファイルではありません: " + entry.u8string(), status_ec.value()));
        }
        if (count == std::numeric_limits<std::uint32_t>::max()) {
            return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "ベースライン世代数が上限を超えています"));
        }
        ++count;
    }
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "ベースライン世代の列挙中に失敗しました: " + ec.message(), ec.value()));
    if (count >= max_generations) {
        return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "ベースライン世代上限に達しました。既存世代は自動削除しません"));
    }
    return Result<void>::Success();
}

bool PathComponentEquals(const fs::path& left, const fs::path& right) {
#ifdef _WIN32
    const std::wstring left_part = left.native();
    const std::wstring right_part = right.native();
    if (left_part.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        right_part.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return false;
    return CompareStringOrdinal(left_part.data(), static_cast<int>(left_part.size()),
                                right_part.data(), static_cast<int>(right_part.size()), TRUE) == CSTR_EQUAL;
#else
    return left == right;
#endif
}

bool IsSameOrWithinPath(const fs::path& candidate, const fs::path& parent) {
    const fs::path normalized_candidate = candidate.lexically_normal();
    const fs::path normalized_parent = parent.lexically_normal();
    auto candidate_part = normalized_candidate.begin();
    for (auto parent_part = normalized_parent.begin(); parent_part != normalized_parent.end(); ++parent_part, ++candidate_part) {
        if (candidate_part == normalized_candidate.end() || !PathComponentEquals(*candidate_part, *parent_part)) return false;
    }
    return true;
}

bool IsAllowedEntryPath(const std::string& path, bool is_directory) {
    if (path == "manifest.json" || path == "target.json") return !is_directory;
    if (path == "box") return is_directory;
    if (path.rfind("box/", 0) == 0) return true;
    if (path == "memory") return is_directory;
    if (path.rfind("memory/", 0) == 0) return true;
    if (path == "threads.json" || path == "handles.json" || path == "modules.json") return !is_directory;
    return false;
}

struct ManifestEntry {
    std::string path;
    std::string type;
    std::uint64_t size{0};
    std::string sha256;
};

struct ParsedManifest {
    std::string format;
    std::uint64_t format_version{0};
    std::string baseline_name;
    std::string baseline_memo;
    std::vector<ManifestEntry> entries;
};

class ManifestParser {
public:
    explicit ManifestParser(const std::string& text) : text_(text) {}

    bool Parse(ParsedManifest& manifest) {
        if (!Consume('{')) return false;
        std::set<std::string> keys;
        bool closed = false;
        do {
            std::string key;
            if (!ParseString(key) || !keys.insert(key).second || !Consume(':')) return false;
            if (key == "format") {
                if (!ParseString(manifest.format)) return false;
            } else if (key == "format_version") {
                if (!ParseUnsigned(manifest.format_version)) return false;
            } else if (key == "entries") {
                if (!ParseEntries(manifest.entries)) return false;
            } else if (key == "baseline_name") {
                if (!ParseString(manifest.baseline_name)) return false;
            } else if (key == "baseline_memo") {
                if (!ParseString(manifest.baseline_memo)) return false;
            } else if (key == "created_utc" || key == "box_name" || key == "app_name" ||
                       key == "sandboxie_version" || key == "boot_id" || key == "os_build" || key == "bitness") {
                std::string ignored;
                if (!ParseString(ignored)) return false;
            } else {
                return false;
            }
            if (Consume('}')) { closed = true; break; }
        } while (Consume(','));
        if (!closed || (keys.size() != 10 && keys.size() != 12)) return false;
        if ((keys.count("baseline_name") != 0) != (keys.count("baseline_memo") != 0)) return false;
        SkipWhitespace();
        return position_ == text_.size();
    }

private:
    void SkipWhitespace() {
        while (position_ < text_.size() && (text_[position_] == ' ' || text_[position_] == '\t' ||
               text_[position_] == '\r' || text_[position_] == '\n')) ++position_;
    }

    bool Consume(char expected) {
        SkipWhitespace();
        if (position_ >= text_.size() || text_[position_] != expected) return false;
        ++position_;
        return true;
    }

    bool ParseHexCodeUnit(std::uint16_t& value) {
        if (position_ + 4 > text_.size()) return false;
        value = 0;
        for (unsigned i = 0; i < 4; ++i) {
            const char c = text_[position_++];
            unsigned digit = 0;
            if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
            else return false;
            value = static_cast<std::uint16_t>((value << 4) | digit);
        }
        return true;
    }

    static void AppendUtf8(std::uint32_t codepoint, std::string& output) {
        if (codepoint <= 0x7f) output.push_back(static_cast<char>(codepoint));
        else if (codepoint <= 0x7ff) {
            output.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else if (codepoint <= 0xffff) {
            output.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
            output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else {
            output.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
            output.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
            output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        }
    }

    bool ParseString(std::string& value) {
        SkipWhitespace();
        if (position_ >= text_.size() || text_[position_++] != '"') return false;
        value.clear();
        while (position_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[position_++]);
            if (c == '"') return IsValidUtf8(value);
            if (c < 0x20) return false;
            if (c != '\\') { value.push_back(static_cast<char>(c)); continue; }
            if (position_ >= text_.size()) return false;
            const char escape = text_[position_++];
            switch (escape) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                std::uint16_t first = 0;
                if (!ParseHexCodeUnit(first)) return false;
                std::uint32_t codepoint = first;
                if (first >= 0xd800 && first <= 0xdbff) {
                    if (position_ + 2 > text_.size() || text_[position_] != '\\' || text_[position_ + 1] != 'u') return false;
                    position_ += 2;
                    std::uint16_t second = 0;
                    if (!ParseHexCodeUnit(second) || second < 0xdc00 || second > 0xdfff) return false;
                    codepoint = 0x10000 + ((static_cast<std::uint32_t>(first) - 0xd800) << 10) + (static_cast<std::uint32_t>(second) - 0xdc00);
                } else if (first >= 0xdc00 && first <= 0xdfff) return false;
                AppendUtf8(codepoint, value);
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    bool ParseUnsigned(std::uint64_t& value) {
        SkipWhitespace();
        if (position_ >= text_.size() || text_[position_] < '0' || text_[position_] > '9') return false;
        value = 0;
        if (text_[position_] == '0') { ++position_; return true; }
        while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') {
            const unsigned digit = static_cast<unsigned>(text_[position_++] - '0');
            if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) return false;
            value = value * 10 + digit;
        }
        return true;
    }

    bool ParseEntries(std::vector<ManifestEntry>& entries) {
        if (!Consume('[')) return false;
        if (Consume(']')) return true;
        for (;;) {
            ManifestEntry entry;
            if (!ParseEntry(entry)) return false;
            entries.push_back(std::move(entry));
            if (Consume(']')) return true;
            if (!Consume(',')) return false;
        }
    }

    bool ParseEntry(ManifestEntry& entry) {
        if (!Consume('{')) return false;
        std::set<std::string> keys;
        bool closed = false;
        do {
            std::string key;
            if (!ParseString(key) || !keys.insert(key).second || !Consume(':')) return false;
            if (key == "path") { if (!ParseString(entry.path)) return false; }
            else if (key == "type") { if (!ParseString(entry.type)) return false; }
            else if (key == "size") { if (!ParseUnsigned(entry.size)) return false; }
            else if (key == "sha256") { if (!ParseString(entry.sha256)) return false; }
            else return false;
            if (Consume('}')) { closed = true; break; }
        } while (Consume(','));
        return closed && keys.size() == 4;
    }

    const std::string& text_;
    std::size_t position_{0};
};

bool ParseManifest(const std::string& text, ParsedManifest& manifest) {
    return IsValidUtf8(text) && ManifestParser(text).Parse(manifest);
}

class TargetJsonParser {
public:
    explicit TargetJsonParser(const std::string& text) : text_(text) {}

    bool ParseObjectDocument() {
        SkipWhitespace();
        if (position_ >= text_.size() || text_[position_] != '{' || !ParseValue(0)) return false;
        SkipWhitespace();
        return position_ == text_.size();
    }

private:
    void SkipWhitespace() {
        while (position_ < text_.size() && (text_[position_] == ' ' || text_[position_] == '\t' ||
               text_[position_] == '\r' || text_[position_] == '\n')) ++position_;
    }

    bool Consume(char expected) {
        SkipWhitespace();
        if (position_ >= text_.size() || text_[position_] != expected) return false;
        ++position_;
        return true;
    }

    static void AppendUtf8(std::uint32_t codepoint, std::string& output) {
        if (codepoint <= 0x7f) output.push_back(static_cast<char>(codepoint));
        else if (codepoint <= 0x7ff) {
            output.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else if (codepoint <= 0xffff) {
            output.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
            output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else {
            output.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
            output.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
            output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        }
    }

    bool ParseHexCodeUnit(std::uint16_t& value) {
        if (position_ + 4 > text_.size()) return false;
        value = 0;
        for (unsigned i = 0; i < 4; ++i) {
            const char c = text_[position_++];
            unsigned digit = 0;
            if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
            else return false;
            value = static_cast<std::uint16_t>((value << 4) | digit);
        }
        return true;
    }

    bool ParseString() {
        SkipWhitespace();
        if (position_ >= text_.size() || text_[position_++] != '"') return false;
        std::string value;
        while (position_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[position_++]);
            if (c == '"') return IsValidUtf8(value);
            if (c < 0x20) return false;
            if (c != '\\') { value.push_back(static_cast<char>(c)); continue; }
            if (position_ >= text_.size()) return false;
            const char escape = text_[position_++];
            switch (escape) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                std::uint16_t first = 0;
                if (!ParseHexCodeUnit(first)) return false;
                std::uint32_t codepoint = first;
                if (first >= 0xd800 && first <= 0xdbff) {
                    if (position_ + 2 > text_.size() || text_[position_] != '\\' || text_[position_ + 1] != 'u') return false;
                    position_ += 2;
                    std::uint16_t second = 0;
                    if (!ParseHexCodeUnit(second) || second < 0xdc00 || second > 0xdfff) return false;
                    codepoint = 0x10000 + ((static_cast<std::uint32_t>(first) - 0xd800) << 10) + (static_cast<std::uint32_t>(second) - 0xdc00);
                } else if (first >= 0xdc00 && first <= 0xdfff) return false;
                AppendUtf8(codepoint, value);
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    bool ParseLiteral(const char* literal) {
        const std::size_t length = std::char_traits<char>::length(literal);
        if (position_ + length > text_.size() || text_.compare(position_, length, literal) != 0) return false;
        position_ += length;
        return true;
    }

    bool ParseNumber() {
        if (position_ < text_.size() && text_[position_] == '-') ++position_;
        if (position_ >= text_.size()) return false;
        if (text_[position_] == '0') ++position_;
        else {
            if (text_[position_] < '1' || text_[position_] > '9') return false;
            while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
        }
        if (position_ < text_.size() && text_[position_] == '.') {
            ++position_;
            const std::size_t digits = position_;
            while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
            if (position_ == digits) return false;
        }
        if (position_ < text_.size() && (text_[position_] == 'e' || text_[position_] == 'E')) {
            ++position_;
            if (position_ < text_.size() && (text_[position_] == '+' || text_[position_] == '-')) ++position_;
            const std::size_t digits = position_;
            while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
            if (position_ == digits) return false;
        }
        return true;
    }

    bool ParseObject(unsigned depth) {
        if (!Consume('{')) return false;
        if (Consume('}')) return true;
        for (;;) {
            if (!ParseString() || !Consume(':') || !ParseValue(depth + 1)) return false;
            if (Consume('}')) return true;
            if (!Consume(',')) return false;
        }
    }

    bool ParseArray(unsigned depth) {
        if (!Consume('[')) return false;
        if (Consume(']')) return true;
        for (;;) {
            if (!ParseValue(depth + 1)) return false;
            if (Consume(']')) return true;
            if (!Consume(',')) return false;
        }
    }

    bool ParseValue(unsigned depth) {
        if (depth > 128) return false;
        SkipWhitespace();
        if (position_ >= text_.size()) return false;
        switch (text_[position_]) {
        case '{': return ParseObject(depth);
        case '[': return ParseArray(depth);
        case '"': return ParseString();
        case 't': return ParseLiteral("true");
        case 'f': return ParseLiteral("false");
        case 'n': return ParseLiteral("null");
        default: return text_[position_] == '-' || (text_[position_] >= '0' && text_[position_] <= '9') ? ParseNumber() : false;
        }
    }

    const std::string& text_;
    std::size_t position_{0};
};

bool IsValidTargetJson(const std::string& text) {
    return IsValidUtf8(text) && TargetJsonParser(text).ParseObjectDocument();
}

Result<ArchiveInfo> ProcessArchive(const fs::path& archive_path,
                                   const VerifyOptions& options,
                                   const fs::path* staging_directory,
                                   bool materialize_box_only = false) {
    ZstdReader reader(archive_path);
    if (!reader.Ready()) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, reader.Error()));

    std::array<std::uint8_t, 12> header{};
    auto read_header = reader.ReadExact(header.data(), header.size());
    if (!read_header.ok) return Result<ArchiveInfo>::Failure(read_header.error);
    if (!std::equal(kMagic.begin(), kMagic.end(), header.begin())) {
        return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "SBXSTATEマジックが一致しません"));
    }
    const std::uint32_t version = GetU32(header.data() + 8);
    if (version != kFormatVersion) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::UnsupportedVersion, "未対応のアーカイブ版数です"));

    ArchiveInfo info;
    std::set<PathKey, PathKeyLess> seen_paths;
    std::set<PathKey, PathKeyLess> seen_files;
    std::set<PathKey, PathKeyLess> paths_with_descendants;
    std::string manifest;
    std::string target_json;
    std::string memory_metadata;
    bool saw_target = false;
    bool saw_box = false;
    bool saw_memory = false;
    bool saw_memory_metadata = false;
    bool saw_manifest = false;
    std::uint32_t record_count = 0;
    const std::uint64_t max_manifest_bytes = std::min(options.max_manifest_bytes, kDefaultMaxManifestBytes);

    for (;;) {
        std::uint8_t kind = 0;
        auto kind_read = reader.ReadExact(&kind, 1);
        if (!kind_read.ok) return Result<ArchiveInfo>::Failure(kind_read.error);
        if (kind == 0) break;
        if (kind != 1 && kind != 2) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "不正なエントリ種別です"));
        const bool directory = kind == 2;
        std::array<std::uint8_t, 12> fixed{};
        auto fixed_read = reader.ReadExact(fixed.data(), fixed.size());
        if (!fixed_read.ok) return Result<ArchiveInfo>::Failure(fixed_read.error);
        const std::uint32_t path_length = GetU32(fixed.data());
        const std::uint64_t size = GetU64(fixed.data() + 4);
        if (path_length == 0 || path_length > options.max_path_bytes) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::LimitExceeded, "アーカイブ内パス長が上限外です"));
        }
        Digest expected{};
        auto digest_read = reader.ReadExact(expected.data(), expected.size());
        if (!digest_read.ok) return Result<ArchiveInfo>::Failure(digest_read.error);
        std::string path(path_length, '\0');
        auto path_read = reader.ReadExact(reinterpret_cast<std::uint8_t*>(&path[0]), path.size());
        if (!path_read.ok) return Result<ArchiveInfo>::Failure(path_read.error);
        if (!IsSafeRelativePath(path, options.max_path_bytes)) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::UnsafePath, "危険または不正なアーカイブパスを拒否しました: " + path));
        }
        if (!IsAllowedEntryPath(path, directory)) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "未対応のアーカイブエントリです: " + path));
        }
        PathKey path_key;
        if (!MakeWindowsPathKey(path, path_key) || !seen_paths.insert(path_key).second) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "重複またはWindows上で衝突するエントリです: " + path));
        }
        if (!directory && paths_with_descendants.find(path_key) != paths_with_descendants.end()) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "ファイルが別エントリの親になっています: " + path));
        }
        std::size_t ancestor_end = path.find('/');
        while (ancestor_end != std::string::npos) {
            PathKey ancestor_key;
            if (!MakeWindowsPathKey(path.substr(0, ancestor_end), ancestor_key)) {
                return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "親パスを正規化できません: " + path));
            }
            if (seen_files.find(ancestor_key) != seen_files.end()) {
                return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "ファイルが別エントリの親になっています: " + path));
            }
            paths_with_descendants.insert(std::move(ancestor_key));
            ancestor_end = path.find('/', ancestor_end + 1);
        }
        if (!directory) seen_files.insert(path_key);
        if (++record_count > options.max_entries) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::LimitExceeded, "エントリ数上限を超えました"));
        if (directory && size != 0) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "ディレクトリエントリにデータがあります: " + path));
        if (size > options.max_total_bytes || info.total_uncompressed_bytes > options.max_total_bytes - size) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::LimitExceeded, "展開データ量の上限を超えました"));
        }
        info.total_uncompressed_bytes += size;

        if (record_count == 1) {
            if (path != "manifest.json" || directory || size > max_manifest_bytes) {
                return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "最初のエントリは小さなmanifest.jsonでなければなりません"));
            }
            saw_manifest = true;
            manifest.resize(static_cast<std::size_t>(size));
        } else if (record_count == 2) {
            if (path != "target.json" || directory) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "2番目のエントリはtarget.jsonでなければなりません"));
            if (size > std::min(options.max_target_bytes, kDefaultMaxTargetBytes)) {
                return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::LimitExceeded, "target.jsonのサイズ上限を超えました"));
            }
            target_json.resize(static_cast<std::size_t>(size));
            saw_target = true;
        }
        if (path == "target.json") saw_target = true;
        if (path == "box") saw_box = true;
        if (path == "box/" || path.rfind("box/", 0) == 0) saw_box = true;
        if (path == "memory" || path.rfind("memory/", 0) == 0) saw_memory = true;
        if (path == "memory/regions.json") {
            if (directory || size > kDefaultMaxManifestBytes) {
                return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::LimitExceeded, "memory/regions.jsonの形式またはサイズ上限が不正です"));
            }
            memory_metadata.resize(static_cast<std::size_t>(size));
            saw_memory_metadata = true;
        }

        const bool materialize_entry = staging_directory != nullptr &&
            (!materialize_box_only || path == "box" || path.rfind("box/", 0) == 0);
        fs::path output_path;
        ExclusiveOutputFile output;
        bool output_open = false;
        if (materialize_entry) {
            output_path = *staging_directory;
            std::string materialized_path = path;
            if (materialize_box_only) {
                materialized_path = path == "box" ? std::string{} : path.substr(4);
            }
            std::size_t start = 0;
            while (start < materialized_path.size()) {
                const std::size_t slash = materialized_path.find('/', start);
                const std::size_t stop = (slash == std::string::npos) ? materialized_path.size() : slash;
                output_path /= fs::u8path(materialized_path.substr(start, stop - start));
                if (slash == std::string::npos) break;
                start = slash + 1;
            }
            if (directory) {
                std::error_code ec;
                fs::create_directories(output_path, ec);
                if (ec) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "展開先ディレクトリを作成できません: " + ec.message(), ec.value()));
            } else {
                std::error_code ec;
                fs::create_directories(output_path.parent_path(), ec);
                if (ec) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "展開先親ディレクトリを作成できません: " + ec.message(), ec.value()));
                if (!output.Open(output_path, ec)) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "展開先ファイルを排他的に作成できません: " + path, ec.value()));
                output_open = true;
            }
        }

        Sha256 hash;
        std::int64_t native = 0;
        if (!hash.Init(native)) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "SHA-256初期化に失敗しました", native));
        std::uint64_t remaining = size;
        std::array<std::uint8_t, kIoChunk> buffer{};
        std::size_t manifest_offset = 0;
        std::size_t memory_metadata_offset = 0;
        while (remaining > 0) {
            const std::size_t amount = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buffer.size()));
            auto data_read = reader.ReadExact(buffer.data(), amount);
            if (!data_read.ok) return Result<ArchiveInfo>::Failure(data_read.error);
            if (!hash.Update(buffer.data(), amount, native)) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "SHA-256更新に失敗しました", native));
            if (record_count == 1) {
                std::copy_n(reinterpret_cast<const char*>(buffer.data()), amount, manifest.begin() + static_cast<std::ptrdiff_t>(manifest_offset));
                manifest_offset += amount;
            } else if (record_count == 2) {
                const std::size_t target_offset = static_cast<std::size_t>(size - remaining);
                std::copy_n(reinterpret_cast<const char*>(buffer.data()), amount, target_json.begin() + static_cast<std::ptrdiff_t>(target_offset));
            } else if (path == "memory/regions.json") {
                std::copy_n(reinterpret_cast<const char*>(buffer.data()), amount,
                            memory_metadata.begin() + static_cast<std::ptrdiff_t>(memory_metadata_offset));
                memory_metadata_offset += amount;
            }
            if (output_open) {
                output.Stream().write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(amount));
                if (!output.Stream()) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "展開ファイルへの書き込みに失敗しました: " + path));
            }
            remaining -= amount;
        }
        Digest actual{};
        if (!hash.Finish(actual, native)) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "SHA-256確定に失敗しました", native));
        if (actual != expected) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IntegrityError, "SHA-256が一致しません: " + path));
        if (output_open && !output.Close()) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IoError, "展開ファイルをflushまたはcloseできません: " + path));
        }

        ArchiveEntryInfo entry;
        entry.path = path;
        entry.size = size;
        entry.is_directory = directory;
        entry.sha256 = Hex(actual);
        info.entries.push_back(entry);
    }

    if (!saw_manifest || !saw_target || !saw_box) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "必須エントリ(manifest.json/target.json/box)がありません"));
    auto end_check = reader.EnsureCleanEnd();
    if (!end_check.ok) return Result<ArchiveInfo>::Failure(end_check.error);
    ParsedManifest parsed_manifest;
    if (!ParseManifest(manifest, parsed_manifest)) {
        return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "manifest.jsonが規定のJSON構造ではありません"));
    }
    if (parsed_manifest.format_version != kFormatVersion) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::UnsupportedVersion, "manifestの版数が未対応です"));
    if (!IsValidTargetJson(target_json)) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "target.jsonが有効なJSONオブジェクトではありません"));
    const bool is_state = parsed_manifest.format == "sbxstate";
    const bool is_baseline = parsed_manifest.format == "sbxbase";
    if (is_state == is_baseline) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "manifestのformatが不正です"));
    if (is_state && (!parsed_manifest.baseline_name.empty() || !parsed_manifest.baseline_memo.empty())) {
        return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "sbxstateにbaseline専用metadataがあります"));
    }
    if (saw_memory && (is_baseline || !saw_memory_metadata || !IsValidTargetJson(memory_metadata))) {
        return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArchive, "memory/regions.jsonがない、JSONが不正、またはベースラインにメモリデータがあります"));
    }
    info.kind = is_state ? ArchiveKind::State : ArchiveKind::Baseline;
    info.baseline_name = parsed_manifest.baseline_name;
    info.baseline_memo = parsed_manifest.baseline_memo;
    if (parsed_manifest.entries.size() + 1 != info.entries.size()) {
        return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IntegrityError, "manifestのエントリ一覧件数が一致しません"));
    }
    for (std::size_t i = 0; i < parsed_manifest.entries.size(); ++i) {
        const auto& expected = parsed_manifest.entries[i];
        const auto& actual = info.entries[i + 1];
        const std::string actual_type = actual.is_directory ? "directory" : "file";
        if (expected.path != actual.path || expected.type != actual_type || expected.size != actual.size || expected.sha256 != actual.sha256) {
            return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::IntegrityError, "manifestのエントリ記述が実データと一致しません"));
        }
    }
    return Result<ArchiveInfo>::Success(std::move(info));
}

Result<std::vector<Entry>> CollectEntries(const fs::path& source, const PackOptions& options) {
    std::error_code ec;
    if (!fs::exists(source, ec) || ec || !fs::is_directory(source, ec) || ec) {
        return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::InvalidArgument, "入力元は存在するディレクトリである必要があります"));
    }
    if (HasReparsePoint(source)) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::UnsafePath, "入力元ディレクトリがreparse pointまたはsymlinkです"));
    const fs::path root = fs::canonical(source, ec);
    if (ec) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "入力元を正規化できません: " + ec.message(), ec.value()));

    std::vector<Entry> entries;
    Entry root_entry;
    root_entry.path = "box";
    root_entry.directory = true;
    root_entry.digest = EmptyDigest();
    entries.push_back(root_entry);
    std::set<PathKey, PathKeyLess> seen_paths;
    PathKey root_key;
    if (!MakeWindowsPathKey(root_entry.path, root_key)) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::UnsafePath, "ルートパスを正規化できません"));
    seen_paths.insert(std::move(root_key));
    std::uint64_t total = 0;

    fs::recursive_directory_iterator iterator(root, fs::directory_options::none, ec);
    fs::recursive_directory_iterator end;
    if (ec) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "入力元を列挙できません: " + ec.message(), ec.value()));
    while (iterator != end) {
        if (ec) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "入力元の走査に失敗しました: " + ec.message(), ec.value()));
        const fs::path current = iterator->path();
        if (HasReparsePoint(current)) {
            if (iterator->is_directory(ec)) iterator.disable_recursion_pending();
            return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::UnsafePath, "symlink/reparse pointを含む入力は安全のため拒否しました: " + current.u8string()));
        }
        const auto relative = current.lexically_relative(root);
        if (relative.empty()) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "相対パスを生成できません: " + current.u8string()));
        Entry entry;
        entry.path = "box/" + ToUtf8(relative);
        entry.source = current;
        if (!IsSafeRelativePath(entry.path, 32768)) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::UnsafePath, "入力元のパスがアーカイブに不適切です: " + entry.path));
        PathKey path_key;
        if (!MakeWindowsPathKey(entry.path, path_key) || !seen_paths.insert(std::move(path_key)).second) {
            return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::UnsafePath, "入力元に重複またはWindows上で衝突するパスがあります: " + entry.path));
        }
        const auto status = iterator->symlink_status(ec);
        if (ec) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "ファイル種別を確認できません: " + ec.message(), ec.value()));
        if (fs::is_directory(status)) {
            entry.directory = true;
            entry.digest = EmptyDigest();
        } else if (fs::is_regular_file(status)) {
            entry.directory = false;
            entry.size = fs::file_size(current, ec);
            if (ec) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "ファイルサイズを取得できません: " + ec.message(), ec.value()));
            if (entry.size > options.max_total_bytes || total > options.max_total_bytes - entry.size) {
                return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::LimitExceeded, "入力元の合計サイズ上限を超えました"));
            }
            total += entry.size;
            auto digest = HashFile(current, options.max_total_bytes);
            if (!digest.ok) return Result<std::vector<Entry>>::Failure(digest.error);
            entry.digest = digest.value;
        } else {
            return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::UnsafePath, "通常ファイル/ディレクトリ以外の入力を拒否しました: " + current.u8string()));
        }
        entries.push_back(std::move(entry));
        if (entries.size() + 2 > options.max_entries) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::LimitExceeded, "入力エントリ数の上限を超えました"));
        iterator.increment(ec);
        if (ec) return Result<std::vector<Entry>>::Failure(MakeError(ErrorCode::IoError, "入力元の走査に失敗しました: " + ec.message(), ec.value()));
    }
    std::sort(entries.begin() + 1, entries.end(), [](const Entry& a, const Entry& b) { return a.path < b.path; });
    return Result<std::vector<Entry>>::Success(std::move(entries));
}

Result<void> AppendMemorySnapshotEntries(std::vector<Entry>& entries, const PackOptions& options) {
    if (options.memory_snapshot_directory.empty()) return Result<void>::Success();
    if (options.kind != ArchiveKind::State) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "メモリ取得データは.sbxstateにのみ格納できます"));
    }
    const fs::path supplied_root = fs::u8path(options.memory_snapshot_directory);
    std::error_code ec;
    if (!fs::exists(supplied_root, ec) || ec || !fs::is_directory(supplied_root, ec) || ec || HasReparsePoint(supplied_root)) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "メモリ取得元はreparse pointでない既存ディレクトリが必要です", ec.value()));
    }
    const fs::path root = fs::canonical(supplied_root, ec);
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得元を正規化できません: " + ec.message(), ec.value()));

    std::set<PathKey, PathKeyLess> seen_paths;
    for (const auto& existing : entries) {
        PathKey key;
        if (!MakeWindowsPathKey(existing.path, key) || !seen_paths.insert(std::move(key)).second) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "既存エントリのパス衝突を検出しました: " + existing.path));
        }
    }
    Entry memory_root;
    memory_root.path = "memory";
    memory_root.directory = true;
    memory_root.digest = EmptyDigest();
    PathKey root_key;
    if (!MakeWindowsPathKey(memory_root.path, root_key) || !seen_paths.insert(std::move(root_key)).second) {
        return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "memory/ルートを追加できません"));
    }
    entries.push_back(std::move(memory_root));

    bool saw_regions_json = false;
    std::uint64_t memory_bytes = 0;
    fs::recursive_directory_iterator iterator(root, fs::directory_options::none, ec);
    fs::recursive_directory_iterator end;
    if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得元を列挙できません: " + ec.message(), ec.value()));
    while (iterator != end) {
        if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得元の走査に失敗しました: " + ec.message(), ec.value()));
        const fs::path current = iterator->path();
        if (HasReparsePoint(current)) {
            if (iterator->is_directory(ec)) iterator.disable_recursion_pending();
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "メモリ取得元にsymlink/reparse pointがあります: " + current.u8string()));
        }
        const fs::path relative = current.lexically_relative(root);
        if (relative.empty()) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得元の相対パスを作れません"));
        Entry entry;
        entry.path = "memory/" + ToUtf8(relative);
        entry.source = current;
        if (!IsSafeRelativePath(entry.path, 32768)) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "メモリ取得元のパスが不正です: " + entry.path));
        }
        PathKey key;
        if (!MakeWindowsPathKey(entry.path, key) || !seen_paths.insert(std::move(key)).second) {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "メモリ取得元に重複またはWindows上で衝突するパスがあります: " + entry.path));
        }
        const auto status = iterator->symlink_status(ec);
        if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得元の種別を確認できません: " + ec.message(), ec.value()));
        if (fs::is_directory(status)) {
            entry.directory = true;
            entry.digest = EmptyDigest();
        } else if (fs::is_regular_file(status)) {
            entry.directory = false;
            entry.size = fs::file_size(current, ec);
            if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得ファイルのサイズを確認できません: " + ec.message(), ec.value()));
            if (entry.size > options.max_total_bytes || memory_bytes > options.max_total_bytes - entry.size) {
                return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "メモリ取得データがアーカイブサイズ上限を超えます"));
            }
            memory_bytes += entry.size;
            auto digest = HashFile(current, options.max_total_bytes);
            if (!digest.ok) return Result<void>::Failure(digest.error);
            entry.digest = digest.value;
            if (entry.path == "memory/regions.json") {
                if (entry.size > kDefaultMaxManifestBytes) {
                    return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "memory/regions.jsonがサイズ上限を超えます"));
                }
                std::ifstream metadata_file(current, std::ios::binary);
                std::string metadata(static_cast<std::size_t>(entry.size), '\0');
                if (!metadata_file || (!metadata.empty() && !metadata_file.read(metadata.data(), static_cast<std::streamsize>(metadata.size()))) ||
                    !IsValidTargetJson(metadata)) {
                    return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "memory/regions.jsonは有効なUTF-8 JSONオブジェクトである必要があります"));
                }
                saw_regions_json = true;
            }
        } else {
            return Result<void>::Failure(MakeError(ErrorCode::UnsafePath, "通常ファイル/ディレクトリ以外のメモリ取得エントリを拒否しました: " + current.u8string()));
        }
        entries.push_back(std::move(entry));
        if (entries.size() + 1 > options.max_entries) {
            return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "メモリ取得データでアーカイブエントリ数上限を超えます"));
        }
        iterator.increment(ec);
        if (ec) return Result<void>::Failure(MakeError(ErrorCode::IoError, "メモリ取得元の走査に失敗しました: " + ec.message(), ec.value()));
    }
    if (!saw_regions_json) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "メモリ取得元に有効なregions.jsonがありません"));
    }
    std::sort(entries.begin() + 1, entries.end(), [](const Entry& a, const Entry& b) { return a.path < b.path; });
    return Result<void>::Success();
}

Result<void> WriteInlineEntry(ZstdWriter& writer, const Entry& entry) {
    if (!WriteRecordHeader(writer, 1, entry)) return Result<void>::Failure(MakeError(ErrorCode::CompressionError, "エントリヘッダーを書けません"));
    if (!entry.inline_data.empty() && !writer.Write(entry.inline_data.data(), entry.inline_data.size())) {
        return Result<void>::Failure(MakeError(ErrorCode::CompressionError, "エントリデータを書けません"));
    }
    return Result<void>::Success();
}

Result<void> WriteSourceEntry(ZstdWriter& writer, const Entry& entry, std::uint64_t max_bytes) {
    if (!WriteRecordHeader(writer, entry.directory ? 2 : 1, entry)) {
        return Result<void>::Failure(MakeError(ErrorCode::CompressionError, "エントリヘッダーを書けません"));
    }
    if (entry.directory) return Result<void>::Success();
    std::ifstream input(entry.source, std::ios::binary);
    if (!input) return Result<void>::Failure(MakeError(ErrorCode::IoError, "入力ファイルを開けません: " + entry.source.u8string()));
    Sha256 hash;
    std::int64_t native = 0;
    if (!hash.Init(native)) return Result<void>::Failure(MakeError(ErrorCode::IoError, "SHA-256初期化に失敗しました", native));
    std::array<std::uint8_t, kIoChunk> buffer{};
    std::uint64_t total = 0;
    while (input) {
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const auto got = input.gcount();
        if (got < 0) return Result<void>::Failure(MakeError(ErrorCode::IoError, "入力ファイルを読めません: " + entry.source.u8string()));
        const auto amount = static_cast<std::size_t>(got);
        if (amount == 0) break;
        if (total > max_bytes || static_cast<std::uint64_t>(amount) > max_bytes - total) return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "入力ファイルサイズ上限を超えました"));
        if (total > entry.size || static_cast<std::uint64_t>(amount) > entry.size - total) return Result<void>::Failure(MakeError(ErrorCode::IntegrityError, "入力ファイルが事前検査後に拡大しました: " + entry.source.u8string()));
        total += amount;
        if (!hash.Update(buffer.data(), amount, native)) return Result<void>::Failure(MakeError(ErrorCode::IoError, "SHA-256更新に失敗しました", native));
        if (!writer.Write(buffer.data(), amount)) return Result<void>::Failure(MakeError(ErrorCode::CompressionError, "圧縮ストリームへの書き込みに失敗しました: " + entry.path));
    }
    if (!input.eof()) return Result<void>::Failure(MakeError(ErrorCode::IoError, "入力ファイルを読めません: " + entry.source.u8string()));
    Digest actual{};
    if (!hash.Finish(actual, native)) return Result<void>::Failure(MakeError(ErrorCode::IoError, "SHA-256確定に失敗しました", native));
    if (total != entry.size || actual != entry.digest) return Result<void>::Failure(MakeError(ErrorCode::IntegrityError, "アーカイブ中に入力ファイルが変更されました: " + entry.source.u8string()));
    return Result<void>::Success();
}

} // namespace

#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
void SetTierARestoreTestFaultMaskForTesting(std::uint32_t mask) noexcept {
    g_tier_a_test_fault_mask.store(mask, std::memory_order_relaxed);
}

void SetTierARestoreTestArchiveReplacementForTesting(const std::string& replacement_path) {
    g_tier_a_test_archive_replacement = replacement_path;
}

void SetRegistryMaintenanceTestFaultMaskForTesting(std::uint32_t mask) noexcept {
    g_registry_maintenance_test_fault_mask.store(mask, std::memory_order_relaxed);
}
#endif

Result<void> PackDirectory(const std::string& source_directory,
                           const std::string& archive_file,
                           const PackOptions& options) {
    if (archive_file.empty() || source_directory.empty()) return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "入力元と出力先を指定してください"));
    if (options.compression_level < ZSTD_minCLevel() || options.compression_level > ZSTD_maxCLevel()) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "Zstandard圧縮レベルが範囲外です"));
    }
    if (options.max_entries < 3 || options.max_total_bytes == 0 || options.max_manifest_bytes == 0) return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "上限値が不正です"));
    if ((options.kind != ArchiveKind::State && options.kind != ArchiveKind::Baseline) ||
        options.baseline_name.size() > 1024 || options.baseline_memo.size() > 65536 ||
        !IsValidUtf8(options.baseline_name) || !IsValidUtf8(options.baseline_memo) ||
        (options.kind == ArchiveKind::State && (!options.baseline_name.empty() || !options.baseline_memo.empty()))) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "archive種別またはbaseline metadataが不正です"));
    }
    if (options.target_json.size() > kDefaultMaxTargetBytes || !IsValidTargetJson(options.target_json)) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "target.jsonがサイズ上限を超えているか有効なUTF-8 JSONオブジェクトではありません"));
    }
    const fs::path source = fs::u8path(source_directory);
    const fs::path destination = fs::u8path(archive_file);
    std::error_code ec;
    if (fs::exists(destination, ec) || ec) return Result<void>::Failure(MakeError(ErrorCode::DestinationExists, "出力先は既に存在するか確認できません: " + destination.u8string(), ec.value()));
    const fs::path parent = destination.parent_path().empty() ? fs::current_path() : destination.parent_path();
    if (!fs::exists(parent, ec) || ec || !fs::is_directory(parent, ec)) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "出力先の親ディレクトリがありません: " + parent.u8string(), ec.value()));
    }

    auto collected = CollectEntries(source, options);
    if (!collected.ok) return Result<void>::Failure(collected.error);
    auto entries = std::move(collected.value);
    auto memory_entries = AppendMemorySnapshotEntries(entries, options);
    if (!memory_entries.ok) return memory_entries;
    Entry target;
    target.path = "target.json";
    target.inline_data = options.target_json;
    target.size = target.inline_data.size();
    auto target_digest = HashBytes(reinterpret_cast<const std::uint8_t*>(target.inline_data.data()), target.inline_data.size());
    if (!target_digest.ok) return Result<void>::Failure(target_digest.error);
    target.digest = target_digest.value;
    const std::string manifest_data = FormatManifest(options, entries);
    const std::uint64_t allowed_manifest_bytes = std::min(options.max_manifest_bytes, kDefaultMaxManifestBytes);
    if (manifest_data.size() > allowed_manifest_bytes) {
        return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "生成マニフェストがサイズ上限を超えました"));
    }
    Entry manifest;
    manifest.path = "manifest.json";
    manifest.inline_data = manifest_data;
    manifest.size = manifest.inline_data.size();
    std::uint64_t uncompressed_total = 0;
    auto include_in_total = [&uncompressed_total, &options](std::uint64_t amount) {
        if (amount > options.max_total_bytes || uncompressed_total > options.max_total_bytes - amount) return false;
        uncompressed_total += amount;
        return true;
    };
    for (const auto& entry : entries) {
        if (!entry.directory && !include_in_total(entry.size)) {
            return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "入力とメタデータの合計サイズ上限を超えました"));
        }
    }
    if (!include_in_total(target.size) || !include_in_total(manifest.size)) {
        return Result<void>::Failure(MakeError(ErrorCode::LimitExceeded, "入力とメタデータの合計サイズ上限を超えました"));
    }
    auto manifest_digest = HashBytes(reinterpret_cast<const std::uint8_t*>(manifest.inline_data.data()), manifest.inline_data.size());
    if (!manifest_digest.ok) return Result<void>::Failure(manifest_digest.error);
    manifest.digest = manifest_digest.value;

    fs::path temporary;
    ExclusiveOutputFile output;
    bool temp_created = false;
    for (int attempt = 0; attempt < 32; ++attempt) {
        temporary = destination;
        temporary += RandomSuffix();
        if (output.Open(temporary, ec)) { temp_created = true; break; }
        if (ec != std::errc::file_exists) {
            return Result<void>::Failure(MakeError(ErrorCode::IoError, "一時アーカイブを排他的に作成できません: " + temporary.u8string(), ec.value()));
        }
        ec.clear();
    }
    if (!temp_created) return Result<void>::Failure(MakeError(ErrorCode::IoError, "一時アーカイブ名を確保できません"));

    Result<void> result = Result<void>::Success();
    {
        std::ostream& output_stream = output.Stream();
        ZstdWriter writer(output_stream, options.compression_level);
        if (!writer.Ready()) result = Result<void>::Failure(MakeError(ErrorCode::CompressionError, writer.Error()));
        if (result.ok && !writer.Write(kMagic.data(), kMagic.size())) result = Result<void>::Failure(MakeError(ErrorCode::CompressionError, writer.Error()));
        std::array<std::uint8_t, 4> version{};
        PutU32(version.data(), kFormatVersion);
        if (result.ok && !writer.Write(version.data(), version.size())) result = Result<void>::Failure(MakeError(ErrorCode::CompressionError, writer.Error()));
        if (result.ok) {
            auto r = WriteInlineEntry(writer, manifest);
            if (!r.ok) result = r;
        }
        if (result.ok) {
            auto r = WriteInlineEntry(writer, target);
            if (!r.ok) result = r;
        }
        for (const auto& entry : entries) {
            if (!result.ok) break;
            auto entry_result = WriteSourceEntry(writer, entry, options.max_total_bytes);
            if (!entry_result.ok) result = entry_result;
        }
        if (result.ok) {
            const std::uint8_t terminator = 0;
            if (!writer.Write(&terminator, 1) || !writer.Finish()) result = Result<void>::Failure(MakeError(ErrorCode::CompressionError, writer.Error()));
        }
        output_stream.flush();
        if (!output_stream && result.ok) result = Result<void>::Failure(MakeError(ErrorCode::IoError, "一時アーカイブのflushに失敗しました"));
        if (!output.Close() && result.ok) result = Result<void>::Failure(MakeError(ErrorCode::IoError, "一時アーカイブをflushまたはcloseできません"));
    }
    if (!result.ok) {
        fs::remove(temporary, ec);
        return result;
    }
    if (!AtomicRenameNoReplace(temporary, destination, ec)) {
        fs::remove(temporary, ec);
        return Result<void>::Failure(MakeError(ErrorCode::IoError, "完成したアーカイブを原子的に確定できません: " + ec.message(), ec.value()));
    }
    return Result<void>::Success();
}

Result<BaselineSaveSummary> SaveBaseline(const std::string& box_directory,
                                         const std::string& baseline_store_directory,
                                         const BaselineSaveOptions& options) {
    if (!options.confirm_all_box_processes_stopped || !options.confirm_registry_hives_unloaded) {
        return Result<BaselineSaveSummary>::Failure(MakeError(
            ErrorCode::RestorePreconditionFailed,
            "保存前にボックス内の全プロセス停止とRegHive/RegHive.LOG*のアンロードを確認してください"));
    }
    if (options.name.empty() || options.name.size() > 1024 || options.memo.size() > 65536 ||
        !IsValidUtf8(options.name) || !IsValidUtf8(options.memo) || options.max_generations == 0 ||
        options.minimum_free_space_bytes == 0 || !options.pack_options.memory_snapshot_directory.empty()) {
        return Result<BaselineSaveSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "ベースライン名・メモ・上限値または保存オプションが不正です"));
    }

    auto safe_box = ValidateExistingDirectoryPath(box_directory, "FileRootPath");
    if (!safe_box.ok) return Result<BaselineSaveSummary>::Failure(safe_box.error);
    auto safe_store = ValidateExistingDirectoryPath(baseline_store_directory, "ベースライン保存先");
    if (!safe_store.ok) return Result<BaselineSaveSummary>::Failure(safe_store.error);
    const fs::path box = safe_box.value;
    const fs::path store = safe_store.value;
    if (IsSameOrWithinPath(store, box)) {
        return Result<BaselineSaveSummary>::Failure(MakeError(ErrorCode::UnsafePath, "ベースライン保存先をFileRootPath自身またはその内部に置くことはできません"));
    }

    BaselineStoreLock generation_lock;
    std::error_code lock_ec;
    if (!generation_lock.Acquire(store / fs::u8path(".sbxstate-baseline-generations.lock"), lock_ec)) {
        return Result<BaselineSaveSummary>::Failure(MakeError(
            ErrorCode::IoError, "ベースライン世代ロックを取得できません（別の保存処理が進行中の可能性があります）: " +
                                    lock_ec.message(), lock_ec.value()));
    }
    auto generations = CheckBaselineGenerationLimit(box, store, options.max_generations);
    if (!generations.ok) return Result<BaselineSaveSummary>::Failure(generations.error);
    auto free_space = CheckMinimumFreeSpace(store, options.minimum_free_space_bytes);
    if (!free_space.ok) return Result<BaselineSaveSummary>::Failure(free_space.error);

    std::string timestamp = UtcNow();
    timestamp.erase(std::remove_if(timestamp.begin(), timestamp.end(), [](char c) {
        return !((c >= '0' && c <= '9') || c == 'T' || c == 'Z');
    }), timestamp.end());
    const std::string prefix = BaselineGenerationPrefix(box);
    if (prefix.empty()) return Result<BaselineSaveSummary>::Failure(MakeError(ErrorCode::IntegrityError, "ベースライン世代名を生成できません"));

    PackOptions pack_options = options.pack_options;
    pack_options.kind = ArchiveKind::Baseline;
    pack_options.baseline_name = options.name;
    pack_options.baseline_memo = options.memo;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        const fs::path archive = store / fs::u8path(prefix + timestamp + "-" + RandomToken() + ".sbxbase");
        auto packed = PackDirectory(box.u8string(), archive.u8string(), pack_options);
        if (!packed.ok) {
            if (packed.error.code == ErrorCode::DestinationExists) continue;
            return Result<BaselineSaveSummary>::Failure(packed.error);
        }
        BaselineSaveSummary summary;
        summary.archive_file = archive.u8string();
        summary.name = options.name;
        summary.memo = options.memo;
        return Result<BaselineSaveSummary>::Success(std::move(summary));
    }
    return Result<BaselineSaveSummary>::Failure(MakeError(ErrorCode::IoError, "一意なベースライン世代ファイル名を確保できません"));
}

Result<ArchiveInfo> VerifyArchive(const std::string& archive_file, const VerifyOptions& options) {
    if (archive_file.empty()) return Result<ArchiveInfo>::Failure(MakeError(ErrorCode::InvalidArgument, "アーカイブを指定してください"));
    return ProcessArchive(fs::u8path(archive_file), options, nullptr);
}

Result<void> ExtractArchive(const std::string& archive_file,
                            const std::string& destination_directory,
                            const VerifyOptions& options) {
    if (archive_file.empty() || destination_directory.empty()) return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "アーカイブと展開先を指定してください"));
    const fs::path destination = fs::u8path(destination_directory);
    std::error_code ec;
    if (fs::exists(destination, ec) || ec) return Result<void>::Failure(MakeError(ErrorCode::DestinationExists, "展開先は既に存在するか確認できません: " + destination.u8string(), ec.value()));
    const fs::path parent = destination.parent_path().empty() ? fs::current_path() : destination.parent_path();
    if (!fs::exists(parent, ec) || ec || !fs::is_directory(parent, ec)) {
        return Result<void>::Failure(MakeError(ErrorCode::InvalidArgument, "展開先の親ディレクトリがありません: " + parent.u8string(), ec.value()));
    }
    fs::path staging;
    bool created = false;
    for (int attempt = 0; attempt < 32; ++attempt) {
        staging = destination;
        staging += RandomSuffix();
        if (CreatePrivateDirectory(staging, ec)) { created = true; break; }
        if (ec != std::errc::file_exists) {
            return Result<void>::Failure(MakeError(ErrorCode::IoError, "所有者専用の一時展開ディレクトリを作成できません: " + ec.message(), ec.value()));
        }
        ec.clear();
    }
    if (!created) return Result<void>::Failure(MakeError(ErrorCode::IoError, "一時展開ディレクトリを作成できません"));
    auto result = ProcessArchive(fs::u8path(archive_file), options, &staging);
    if (!result.ok) {
        fs::remove_all(staging, ec);
        return Result<void>::Failure(result.error);
    }
    if (!AtomicRenameNoReplace(staging, destination, ec)) {
        fs::remove_all(staging, ec);
        return Result<void>::Failure(MakeError(ErrorCode::IoError, "検証済み展開先を原子的に確定できません: " + ec.message(), ec.value()));
    }
    return Result<void>::Success();
}

static Result<TierARestoreSummary> RestoreTierAFromArchiveImpl(
    const std::string& archive_file,
    const std::string& destination_box_directory,
    const TierARestoreOptions& options,
    std::optional<ArchiveKind> required_kind) {
    if (archive_file.empty() || destination_box_directory.empty()) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "アーカイブとボックスのFileRootPathを指定してください"));
    }
    if (!options.confirm_all_box_processes_stopped || !options.confirm_registry_hives_unloaded) {
        return Result<TierARestoreSummary>::Failure(MakeError(
            ErrorCode::RestorePreconditionFailed,
            "適用前にボックス内の全プロセス停止とRegHive/RegHive.LOG*のアンロードを確認してください"));
    }
    if (options.max_backup_generations == 0 || options.minimum_free_space_bytes == 0) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "直前バックアップ世代上限と空き容量下限は正数で指定してください"));
    }

    std::error_code ec;
    fs::path destination = fs::absolute(fs::u8path(destination_box_directory), ec);
    if (ec) return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "FileRootPathを絶対パスにできません: " + ec.message(), ec.value()));
    destination = destination.lexically_normal();
    const fs::path parent = destination.parent_path();
    if (destination.root_path().empty() || destination.filename().empty() ||
        parent.empty() || parent == destination.root_path()) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::UnsafePath, "ファイルシステム直下またはルート自体は復元先にできません"));
    }

    const fs::path relative = destination.relative_path();
    fs::path current = destination.root_path();
    bool destination_exists = false;
    for (auto component = relative.begin(); component != relative.end(); ++component) {
        current /= *component;
        const bool leaf = std::next(component) == relative.end();
        std::error_code status_ec;
        const auto status = fs::symlink_status(current, status_ec);
        if (status_ec || status.type() == fs::file_type::not_found) {
            if (leaf && (!status_ec || IsMissingPathError(status_ec))) {
                return Result<TierARestoreSummary>::Failure(MakeError(
                    ErrorCode::InvalidArgument, "復元先のFileRootPathが存在しません。既存ボックスを指定してください: " + destination.u8string(), status_ec.value()));
            }
            return Result<TierARestoreSummary>::Failure(MakeError(
                ErrorCode::InvalidArgument, "FileRootPathまたは親ディレクトリを確認できません: " + current.u8string(), status_ec.value()));
        }
        if (HasReparsePoint(current)) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::UnsafePath, "symlink/reparse pointを通る復元先は拒否しました: " + current.u8string()));
        }
        if (!leaf && !fs::is_directory(status)) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "FileRootPathの親がディレクトリではありません: " + current.u8string()));
        }
        if (leaf) {
            if (!fs::is_directory(status)) {
                return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "既存の復元先は通常のディレクトリである必要があります: " + current.u8string()));
            }
            destination_exists = true;
        }
    }

    if (destination_exists) {
        auto backup_limit = CheckTierABackupGenerationLimit(destination, options.max_backup_generations);
        if (!backup_limit.ok) return Result<TierARestoreSummary>::Failure(backup_limit.error);
    }

    auto verified = ProcessArchive(fs::u8path(archive_file), options.verification, nullptr);
    if (!verified.ok) return Result<TierARestoreSummary>::Failure(verified.error);
    if (required_kind && verified.value.kind != *required_kind) {
        return Result<TierARestoreSummary>::Failure(MakeError(
            ErrorCode::InvalidArgument, "Reset App to Baselineには.sbxbaseアーカイブを指定してください"));
    }
    bool has_box_directory = false;
    std::uint64_t box_payload_bytes = 0;
    std::set<std::string> explicit_box_directories;
    for (const auto& entry : verified.value.entries) {
        if (entry.path == "box" && entry.is_directory) has_box_directory = true;
        if (entry.path == "box" || entry.path.rfind("box/", 0) == 0) {
            if (entry.is_directory) explicit_box_directories.insert(entry.path);
            if (entry.size > std::numeric_limits<std::uint64_t>::max() - box_payload_bytes) {
                return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "box/の展開サイズが上限を超えます"));
            }
            box_payload_bytes += entry.size;
        }
    }
    if (!has_box_directory) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArchive, "アーカイブにbox/ディレクトリがありません"));
    }

    const auto disk = fs::space(parent, ec);
    if (ec) return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元先の空き容量を確認できません: " + ec.message(), ec.value()));
    std::uint64_t allocation_unit = 0;
#ifdef _WIN32
    DWORD sectors_per_cluster = 0;
    DWORD bytes_per_sector = 0;
    DWORD free_clusters = 0;
    DWORD total_clusters = 0;
    if (!GetDiskFreeSpaceW(parent.root_path().c_str(), &sectors_per_cluster, &bytes_per_sector,
                           &free_clusters, &total_clusters)) {
        const DWORD error = GetLastError();
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元先の割当単位を確認できません", error));
    }
    if (sectors_per_cluster == 0 || bytes_per_sector == 0 ||
        static_cast<std::uint64_t>(sectors_per_cluster) > std::numeric_limits<std::uint64_t>::max() / bytes_per_sector) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元先の割当単位が不正です"));
    }
    allocation_unit = static_cast<std::uint64_t>(sectors_per_cluster) * bytes_per_sector;
#else
    struct statvfs volume_stats{};
    if (::statvfs(parent.c_str(), &volume_stats) != 0) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元先の割当単位を確認できません", errno));
    }
    allocation_unit = static_cast<std::uint64_t>(volume_stats.f_frsize != 0 ? volume_stats.f_frsize : volume_stats.f_bsize);
#endif
    if (allocation_unit == 0) return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元先の割当単位がゼロです"));
    std::uint64_t estimated_allocation = options.minimum_free_space_bytes;
    for (const auto& entry : verified.value.entries) {
        if (entry.path != "box" && entry.path.rfind("box/", 0) != 0) continue;
        const std::uint64_t data_clusters = entry.is_directory || entry.size == 0
            ? 0
            : entry.size / allocation_unit + (entry.size % allocation_unit == 0 ? 0 : 1);
        // Reserve at least one cluster per entry for data/directory storage and
        // one more for filesystem metadata, avoiding tiny-file underestimates.
        const std::uint64_t entry_clusters = std::max<std::uint64_t>(1, data_clusters) + 1;
        if (entry_clusters > std::numeric_limits<std::uint64_t>::max() / allocation_unit) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "box/の割当見積もりが上限を超えます"));
        }
        const std::uint64_t entry_allocation = entry_clusters * allocation_unit;
        if (entry_allocation > std::numeric_limits<std::uint64_t>::max() - estimated_allocation) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "box/の割当見積もりが上限を超えます"));
        }
        estimated_allocation += entry_allocation;
    }
    std::set<std::string> implicit_box_directories;
    for (const auto& entry : verified.value.entries) {
        if (entry.path != "box" && entry.path.rfind("box/", 0) != 0) continue;
        std::size_t separator = entry.path.find('/');
        while (separator != std::string::npos) {
            const std::string parent_path = entry.path.substr(0, separator);
            if (explicit_box_directories.find(parent_path) == explicit_box_directories.end()) {
                implicit_box_directories.insert(parent_path);
            }
            separator = entry.path.find('/', separator + 1);
        }
    }
    for (const auto& ignored_directory : implicit_box_directories) {
        (void)ignored_directory;
        if (allocation_unit > std::numeric_limits<std::uint64_t>::max() / 2) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "暗黙の親ディレクトリを含む割当見積もりが上限を超えます"));
        }
        const std::uint64_t directory_allocation = allocation_unit * 2;
        if (directory_allocation > std::numeric_limits<std::uint64_t>::max() - estimated_allocation) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "暗黙の親ディレクトリを含む割当見積もりが上限を超えます"));
        }
        estimated_allocation += directory_allocation;
    }
    if (disk.available < estimated_allocation) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InsufficientSpace, "クラスタ丸め・明示／暗黙の各ディレクトリ・各エントリの管理領域・設定した予備領域を含む復元容量が不足しています"));
    }

    fs::path staging;
    bool staging_created = false;
    for (int attempt = 0; attempt < 32; ++attempt) {
        staging = parent / fs::u8path(destination.filename().u8string() + RandomSuffix());
        if (CreatePrivateDirectory(staging, ec)) { staging_created = true; break; }
        if (ec != std::errc::file_exists) {
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元ステージを作成できません: " + ec.message(), ec.value()));
        }
        ec.clear();
    }
    if (!staging_created) return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "復元ステージ名を確保できません"));

    if (HasReparsePoint(staging) || !fs::is_directory(staging, ec) || ec) {
        std::error_code cleanup_ec;
        fs::remove_all(staging, cleanup_ec);
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::UnsafePath, "復元ステージが通常のディレクトリではありません", ec.value()));
    }

#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
    if (ConsumeTierARestoreTestFault(TierARestoreTestFault::ReplaceArchiveAfterVerification)) {
        std::error_code replace_ec;
        fs::copy_file(fs::u8path(g_tier_a_test_archive_replacement), fs::u8path(archive_file),
                      fs::copy_options::overwrite_existing, replace_ec);
        if (replace_ec) {
            std::error_code cleanup_ec;
            fs::remove_all(staging, cleanup_ec);
            return Result<TierARestoreSummary>::Failure(MakeError(
                ErrorCode::IoError, "検証後の差し替え試験用アーカイブを配置できません: " + replace_ec.message(), replace_ec.value()));
        }
    }
#endif
    auto materialized = ProcessArchive(fs::u8path(archive_file), options.verification, &staging, true);
    if (!materialized.ok) {
        std::error_code cleanup_ec;
        fs::remove_all(staging, cleanup_ec);
        return Result<TierARestoreSummary>::Failure(materialized.error);
    }
    bool same_verified_archive = materialized.value.kind == verified.value.kind &&
        materialized.value.total_uncompressed_bytes == verified.value.total_uncompressed_bytes &&
        materialized.value.entries.size() == verified.value.entries.size();
    for (std::size_t i = 0; same_verified_archive && i < verified.value.entries.size(); ++i) {
        const auto& before = verified.value.entries[i];
        const auto& after = materialized.value.entries[i];
        same_verified_archive = before.path == after.path && before.size == after.size &&
            before.is_directory == after.is_directory && before.sha256 == after.sha256;
    }
    if (!same_verified_archive) {
        std::error_code cleanup_ec;
        fs::remove_all(staging, cleanup_ec);
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IntegrityError, "検証後にアーカイブが差し替わったか内容が変化しました。復元を中止しました"));
    }
    // Tier A maps archive box/ directly onto a private staging root. The old
    // root security policy is applied only after this tree is published.
    const fs::path staged_box = staging;
    if (!fs::is_directory(staged_box, ec) || ec || HasReparsePoint(staged_box)) {
        std::error_code cleanup_ec;
        fs::remove_all(staging, cleanup_ec);
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::UnsafePath, "検証済みステージ内のbox/が通常のディレクトリではありません", ec.value()));
    }

    fs::path backup;
    bool previous_box_backed_up = false;
    if (destination_exists) {
        const auto backup_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms);
        for (int attempt = 0; attempt < 32; ++attempt) {
            backup = parent / fs::u8path(destination.filename().u8string() + ".sbxbak-" + RandomToken());
            if (MoveWithRetry(destination, backup, backup_deadline, ec)) { previous_box_backed_up = true; break; }
            std::error_code collision_ec;
            const auto backup_status = fs::symlink_status(backup, collision_ec);
            if (!collision_ec && backup_status.type() != fs::file_type::not_found) { ec.clear(); continue; }
            std::error_code cleanup_ec;
            fs::remove_all(staging, cleanup_ec);
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "既存ボックスを直前バックアップへ移動できません: " + ec.message(), ec.value()));
        }
        if (!previous_box_backed_up) {
            std::error_code cleanup_ec;
            fs::remove_all(staging, cleanup_ec);
            return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::IoError, "一意な.sbxbakバックアップ名を確保できません"));
        }
    }

    bool published = false;
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
    if (ConsumeTierARestoreTestFault(TierARestoreTestFault::Publish)) {
        ec = std::make_error_code(std::errc::io_error);
    } else {
        published = MoveWithRetry(staging, destination,
            std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms), ec);
    }
#else
    published = MoveWithRetry(staging, destination,
        std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms), ec);
#endif
    if (!published) {
        const std::error_code publish_ec = ec;
        if (previous_box_backed_up) {
            std::error_code rollback_ec;
            bool rolled_back = false;
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
            if (ConsumeTierARestoreTestFault(TierARestoreTestFault::Rollback)) {
                rollback_ec = std::make_error_code(std::errc::io_error);
            } else {
                rolled_back = MoveWithRetry(backup, destination,
                    std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms), rollback_ec);
            }
#else
            rolled_back = MoveWithRetry(backup, destination,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms), rollback_ec);
#endif
            if (!rolled_back) {
                return Result<TierARestoreSummary>::Failure(MakeError(
                    ErrorCode::IoError,
                    "新しいbox/の公開とロールバックに失敗しました。旧ボックスはバックアップに保持: " + backup.u8string() +
                        "; 非公開の新ステージも保持: " + staging.u8string() +
                        "; publish=" + publish_ec.message() + "; rollback=" + rollback_ec.message(),
                    rollback_ec.value()));
            }
        }
        std::error_code cleanup_ec;
        fs::remove_all(staging, cleanup_ec);
        return Result<TierARestoreSummary>::Failure(MakeError(
            ErrorCode::IoError,
            "新しいbox/を原子的に公開できませんでした。既存状態はロールバック済みです: " + publish_ec.message(),
            publish_ec.value()));
    }

    bool root_security_applied = false;
    if (previous_box_backed_up) {
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
        if (ConsumeTierARestoreTestFault(TierARestoreTestFault::RootSecurity)) {
            ec = std::make_error_code(std::errc::permission_denied);
        } else {
            root_security_applied = ApplyRestoreRootSecurity(destination, backup, ec);
        }
#else
        root_security_applied = ApplyRestoreRootSecurity(destination, backup, ec);
#endif
    }
    if (!previous_box_backed_up || !root_security_applied) {
        const std::error_code security_ec = previous_box_backed_up
            ? ec
            : std::make_error_code(std::errc::state_not_recoverable);
        std::error_code stage_move_ec;
        if (!MoveWithRetry(destination, staging,
                           std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms),
                           stage_move_ec)) {
            return Result<TierARestoreSummary>::Failure(MakeError(
                ErrorCode::IoError,
                "新しいbox/のルート権限適用に失敗し、非公開ステージへ戻せません。旧ボックスのバックアップは保持: " +
                    backup.u8string() + "; security=" + security_ec.message() + "; stage-move=" + stage_move_ec.message(),
                stage_move_ec.value()));
        }
        std::error_code rollback_ec;
        bool rolled_back = false;
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
        if (ConsumeTierARestoreTestFault(TierARestoreTestFault::Rollback)) {
            rollback_ec = std::make_error_code(std::errc::io_error);
        } else {
            rolled_back = MoveWithRetry(backup, destination,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms), rollback_ec);
        }
#else
        rolled_back = MoveWithRetry(backup, destination,
            std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms), rollback_ec);
#endif
        if (!rolled_back) {
            return Result<TierARestoreSummary>::Failure(MakeError(
                ErrorCode::IoError,
                "新しいbox/のルート権限適用とロールバックに失敗しました。旧ボックスはバックアップに保持: " +
                    backup.u8string() + "; 新しいステージは保持: " + staging.u8string() +
                    "; security=" + security_ec.message() + "; rollback=" + rollback_ec.message(),
                rollback_ec.value()));
        }
        std::error_code cleanup_ec;
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
        if (ConsumeTierARestoreTestFault(TierARestoreTestFault::Cleanup)) {
            cleanup_ec = std::make_error_code(std::errc::permission_denied);
        } else {
            fs::remove_all(staging, cleanup_ec);
        }
#else
        fs::remove_all(staging, cleanup_ec);
#endif
        const std::string cleanup_note = cleanup_ec
            ? "; 非公開ステージの削除にも失敗し残存: " + staging.u8string() + "; cleanup=" + cleanup_ec.message()
            : std::string{};
        return Result<TierARestoreSummary>::Failure(MakeError(
            ErrorCode::IoError,
            "新しいbox/のルート権限適用に失敗したため旧ボックスへロールバックしました: " +
                security_ec.message() + cleanup_note,
            security_ec.value()));
    }

    TierARestoreSummary summary;
    summary.kind = verified.value.kind;
    summary.previous_box_backed_up = previous_box_backed_up;
    summary.backup_directory = previous_box_backed_up ? backup.u8string() : std::string{};
    summary.archive_entries = verified.value.entries.size();
    summary.box_payload_bytes = box_payload_bytes;
    return Result<TierARestoreSummary>::Success(std::move(summary));
}

Result<TierARestoreSummary> RestoreTierAFromArchive(
    const std::string& archive_file,
    const std::string& destination_box_directory,
    const TierARestoreOptions& options) {
    return RestoreTierAFromArchiveImpl(archive_file, destination_box_directory, options, std::nullopt);
}

Result<TierARestoreSummary> ResetAppToBaseline(
    const std::string& baseline_archive_file,
    const std::string& destination_box_directory,
    const TierARestoreOptions& options) {
    if (!options.confirm_all_box_processes_stopped || !options.confirm_registry_hives_unloaded) {
        return Result<TierARestoreSummary>::Failure(MakeError(
            ErrorCode::RestorePreconditionFailed,
            "巻き戻し前にボックス内の全プロセス停止とRegHive/RegHive.LOG*のアンロードを確認してください"));
    }
    if (baseline_archive_file.empty()) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "ベースラインアーカイブを指定してください"));
    }
    const fs::path archive = fs::u8path(baseline_archive_file);
    if (HasReparsePoint(archive)) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::UnsafePath, "ベースラインアーカイブのsymlink/reparse pointは拒否しました"));
    }
    std::error_code ec;
    const auto archive_status = fs::symlink_status(archive, ec);
    if (ec || !fs::is_regular_file(archive_status)) {
        return Result<TierARestoreSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "ベースラインアーカイブは通常ファイルである必要があります", ec.value()));
    }
    return RestoreTierAFromArchiveImpl(archive.u8string(), destination_box_directory, options, ArchiveKind::Baseline);
}

Result<RegistryMaintenanceSummary> ResetRegistryOnly(
    const std::string& box_directory,
    const RegistryMaintenanceOptions& options) {
    const auto preconditions = CheckRegistryMaintenancePreconditions(options);
    if (!preconditions.ok) return Result<RegistryMaintenanceSummary>::Failure(preconditions.error);

    auto safe_root = ValidateExistingDirectoryPath(box_directory, "FileRootPath");
    if (!safe_root.ok) return Result<RegistryMaintenanceSummary>::Failure(safe_root.error);
    const fs::path root = safe_root.value;

    std::uint64_t registry_bytes = 0;
    auto hive_files = EnumerateRegistryHiveFiles(root, false, options.max_registry_bytes, registry_bytes);
    if (!hive_files.ok) return Result<RegistryMaintenanceSummary>::Failure(hive_files.error);
    if (hive_files.value.empty()) {
        return Result<RegistryMaintenanceSummary>::Success(RegistryMaintenanceSummary{});
    }
    if (hive_files.value.size() > std::numeric_limits<std::uint32_t>::max()) {
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "RegHive項目数が上限を超えます"));
    }

    const fs::path parent = root.parent_path();
    auto free_space = CheckMinimumFreeSpace(parent, options.minimum_free_space_bytes);
    if (!free_space.ok) return Result<RegistryMaintenanceSummary>::Failure(free_space.error);
    auto generation_limit = CheckRegistryBackupGenerationLimit(root, options.max_backup_generations);
    if (!generation_limit.ok) return Result<RegistryMaintenanceSummary>::Failure(generation_limit.error);

    fs::path backup;
    std::error_code ec;
    bool backup_created = false;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        backup = parent / fs::u8path(RegistryBackupPrefix(root) + RandomSuffix());
        if (CreatePrivateDirectory(backup, ec)) {
            backup_created = true;
            break;
        }
        if (!IsAlreadyExistsError(ec)) {
            return Result<RegistryMaintenanceSummary>::Failure(MakeError(ErrorCode::IoError, "レジストリバックアップ用ディレクトリを作成できません: " + ec.message(), ec.value()));
        }
    }
    if (!backup_created) {
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(ErrorCode::IoError, "一意なレジストリバックアップ名を確保できません"));
    }

    std::vector<std::pair<fs::path, fs::path>> moved;
    moved.reserve(hive_files.value.size());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms);
    std::string failure;
    std::int64_t failure_code = 0;
    for (const auto& source : hive_files.value) {
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
        if (moved.size() == 1 && ConsumeRegistryMaintenanceTestFault(RegistryMaintenanceTestFault::FailSecondMove)) {
            failure = "テスト用の二件目移動失敗を注入しました";
            failure_code = std::make_error_code(std::errc::io_error).value();
            break;
        }
#endif
        if (HasReparsePoint(root) || HasReparsePoint(source) || HasReparsePoint(backup)) {
            failure = "移動直前にFileRootPath、RegHive項目、またはバックアップ先がreparse pointへ変化しました";
            break;
        }
        const fs::path destination = backup / source.filename();
        if (!MoveWithRetry(source, destination, deadline, ec)) {
            failure = "RegHive項目をバックアップへ移動できません: " + source.u8string() + ": " + ec.message();
            failure_code = ec.value();
            break;
        }
        moved.emplace_back(source, destination);
    }

    if (!failure.empty()) {
        bool rollback_ok = true;
        std::string rollback_errors;
        const auto rollback_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms);
        for (auto item = moved.rbegin(); item != moved.rend(); ++item) {
            std::error_code rollback_ec;
            if (!MoveWithRetry(item->second, item->first, rollback_deadline, rollback_ec)) {
                rollback_ok = false;
                rollback_errors += "; rollback=" + item->second.u8string() + " -> " + item->first.u8string() + ": " + rollback_ec.message();
            }
        }
        std::error_code cleanup_ec;
        if (rollback_ok) fs::remove(backup, cleanup_ec);
        const std::string retained = (!rollback_ok || cleanup_ec)
            ? "; 回復用バックアップを保持: " + backup.u8string() + (cleanup_ec ? "; cleanup=" + cleanup_ec.message() : std::string{})
            : std::string{};
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(
            ErrorCode::IoError, failure + rollback_errors + retained, failure_code));
    }

    RegistryMaintenanceSummary summary;
    summary.files_processed = static_cast<std::uint32_t>(moved.size());
    summary.bytes_processed = registry_bytes;
    summary.backup_directory = backup.u8string();
    return Result<RegistryMaintenanceSummary>::Success(std::move(summary));
}

Result<RegistryMaintenanceSummary> RestoreRegistryOnlyBackup(
    const std::string& box_directory,
    const std::string& backup_directory,
    const RegistryMaintenanceOptions& options) {
    const auto preconditions = CheckRegistryMaintenancePreconditions(options);
    if (!preconditions.ok) return Result<RegistryMaintenanceSummary>::Failure(preconditions.error);

    auto safe_root = ValidateExistingDirectoryPath(box_directory, "FileRootPath");
    if (!safe_root.ok) return Result<RegistryMaintenanceSummary>::Failure(safe_root.error);
    auto safe_backup = ValidateExistingDirectoryPath(backup_directory, "レジストリバックアップ");
    if (!safe_backup.ok) return Result<RegistryMaintenanceSummary>::Failure(safe_backup.error);
    const fs::path root = safe_root.value;
    const fs::path backup = safe_backup.value;
    if (root.parent_path() != backup.parent_path() ||
        LowerAscii(backup.filename().u8string()).rfind(LowerAscii(RegistryBackupPrefix(root)), 0) != 0) {
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(
            ErrorCode::UnsafePath, "復旧元は対象FileRootPathの直下にある対応済み.sbxbak-registry-*ディレクトリに限られます"));
    }

    std::uint64_t registry_bytes = 0;
    auto hive_files = EnumerateRegistryHiveFiles(backup, true, options.max_registry_bytes, registry_bytes);
    if (!hive_files.ok) return Result<RegistryMaintenanceSummary>::Failure(hive_files.error);
    if (hive_files.value.empty()) {
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "復旧元にRegHiveまたはRegHive.LOG*がありません"));
    }
    if (hive_files.value.size() > std::numeric_limits<std::uint32_t>::max()) {
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(ErrorCode::LimitExceeded, "RegHive項目数が上限を超えます"));
    }

    std::uint64_t existing_bytes = 0;
    auto existing_hives = EnumerateRegistryHiveFiles(root, false, options.max_registry_bytes, existing_bytes);
    if (!existing_hives.ok) return Result<RegistryMaintenanceSummary>::Failure(existing_hives.error);
    if (!existing_hives.value.empty()) {
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(
            ErrorCode::DestinationExists, "復旧先にRegHive/RegHive.LOG*が存在するため上書きせず中止しました"));
    }

    auto free_space = CheckMinimumFreeSpace(root.parent_path(), options.minimum_free_space_bytes);
    if (!free_space.ok) return Result<RegistryMaintenanceSummary>::Failure(free_space.error);

    std::vector<std::pair<fs::path, fs::path>> moved;
    moved.reserve(hive_files.value.size());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms);
    std::error_code ec;
    std::string failure;
    std::int64_t failure_code = 0;
    for (const auto& source : hive_files.value) {
#if defined(SBXSTATE_ENABLE_TEST_HOOKS)
        if (moved.size() == 1 && ConsumeRegistryMaintenanceTestFault(RegistryMaintenanceTestFault::FailSecondMove)) {
            failure = "テスト用の二件目移動失敗を注入しました";
            failure_code = std::make_error_code(std::errc::io_error).value();
            break;
        }
#endif
        if (HasReparsePoint(root) || HasReparsePoint(backup) || HasReparsePoint(source)) {
            failure = "移動直前にFileRootPath、バックアップ、またはRegHive項目がreparse pointへ変化しました";
            break;
        }
        const fs::path destination = root / source.filename();
        if (!MoveWithRetry(source, destination, deadline, ec)) {
            failure = "RegHive項目をFileRootPathへ戻せません: " + source.u8string() + ": " + ec.message();
            failure_code = ec.value();
            break;
        }
        moved.emplace_back(source, destination);
    }

    if (!failure.empty()) {
        bool rollback_ok = true;
        std::string rollback_errors;
        const auto rollback_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.max_wait_ms);
        for (auto item = moved.rbegin(); item != moved.rend(); ++item) {
            std::error_code rollback_ec;
            if (!MoveWithRetry(item->second, item->first, rollback_deadline, rollback_ec)) {
                rollback_ok = false;
                rollback_errors += "; rollback=" + item->second.u8string() + " -> " + item->first.u8string() + ": " + rollback_ec.message();
            }
        }
        const std::string retained = rollback_ok
            ? std::string{}
            : "; 回復用バックアップを保持: " + backup.u8string();
        return Result<RegistryMaintenanceSummary>::Failure(MakeError(ErrorCode::IoError, failure + rollback_errors + retained, failure_code));
    }

    RegistryMaintenanceSummary summary;
    summary.files_processed = static_cast<std::uint32_t>(moved.size());
    summary.bytes_processed = registry_bytes;
    summary.backup_directory = backup.u8string();
    std::error_code cleanup_ec;
    if (!fs::remove(backup, cleanup_ec)) {
        summary.warning = cleanup_ec
            ? "RegHiveは復旧しましたが空のバックアップディレクトリを削除できません: " + backup.u8string() + "; cleanup=" + cleanup_ec.message()
            : "RegHiveは復旧しましたがバックアップディレクトリが空ではありません: " + backup.u8string();
    }
    return Result<RegistryMaintenanceSummary>::Success(std::move(summary));
}

const char* ErrorCodeName(ErrorCode code) noexcept {
    switch (code) {
    case ErrorCode::InvalidArgument: return "InvalidArgument";
    case ErrorCode::IoError: return "IoError";
    case ErrorCode::CompressionError: return "CompressionError";
    case ErrorCode::DecompressionError: return "DecompressionError";
    case ErrorCode::UnsupportedVersion: return "UnsupportedVersion";
    case ErrorCode::IntegrityError: return "IntegrityError";
    case ErrorCode::UnsafePath: return "UnsafePath";
    case ErrorCode::DestinationExists: return "DestinationExists";
    case ErrorCode::LimitExceeded: return "LimitExceeded";
    case ErrorCode::InvalidArchive: return "InvalidArchive";
    case ErrorCode::RestorePreconditionFailed: return "RestorePreconditionFailed";
    case ErrorCode::InsufficientSpace: return "InsufficientSpace";
    }
    return "Unknown";
}

} // namespace sbxstate
