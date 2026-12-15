#include "MimeTypes.h"

#include <algorithm>
#include <array>
#include <cstddef>

#include "../config/Config.h"

namespace fiber::lite_nginx::static_file {
namespace {

struct BuiltinMimeEntry {
    std::string_view ext;
    std::string_view mime;
};

// Sorted lexicographically by `ext` for std::lower_bound.
constexpr std::array<BuiltinMimeEntry, 62> kBuiltinMimeTypes{{
        {.ext = "7z", .mime = "application/x-7z-compressed"},
        {.ext = "atom", .mime = "application/atom+xml"},
        {.ext = "avif", .mime = "image/avif"},
        {.ext = "bin", .mime = "application/octet-stream"},
        {.ext = "bmp", .mime = "image/bmp"},
        {.ext = "br", .mime = "application/brotli"},
        {.ext = "cjs", .mime = "application/javascript"},
        {.ext = "css", .mime = "text/css"},
        {.ext = "csv", .mime = "text/csv"},
        {.ext = "eot", .mime = "application/vnd.ms-fontobject"},
        {.ext = "flac", .mime = "audio/flac"},
        {.ext = "gif", .mime = "image/gif"},
        {.ext = "gz", .mime = "application/gzip"},
        {.ext = "htm", .mime = "text/html"},
        {.ext = "html", .mime = "text/html"},
        {.ext = "ico", .mime = "image/x-icon"},
        {.ext = "jpeg", .mime = "image/jpeg"},
        {.ext = "jpg", .mime = "image/jpeg"},
        {.ext = "js", .mime = "application/javascript"},
        {.ext = "json", .mime = "application/json"},
        {.ext = "m3u8", .mime = "application/vnd.apple.mpegurl"},
        {.ext = "m4a", .mime = "audio/mp4"},
        {.ext = "m4v", .mime = "video/mp4"},
        {.ext = "map", .mime = "application/json"},
        {.ext = "md", .mime = "text/markdown"},
        {.ext = "mjs", .mime = "application/javascript"},
        {.ext = "mov", .mime = "video/quicktime"},
        {.ext = "mp3", .mime = "audio/mpeg"},
        {.ext = "mp4", .mime = "video/mp4"},
        {.ext = "mpeg", .mime = "video/mpeg"},
        {.ext = "mpg", .mime = "video/mpeg"},
        {.ext = "oga", .mime = "audio/ogg"},
        {.ext = "ogg", .mime = "audio/ogg"},
        {.ext = "ogv", .mime = "video/ogg"},
        {.ext = "otf", .mime = "font/otf"},
        {.ext = "pdf", .mime = "application/pdf"},
        {.ext = "png", .mime = "image/png"},
        {.ext = "rss", .mime = "application/rss+xml"},
        {.ext = "rtf", .mime = "application/rtf"},
        {.ext = "shtml", .mime = "text/html"},
        {.ext = "svg", .mime = "image/svg+xml"},
        {.ext = "svgz", .mime = "image/svg+xml"},
        {.ext = "tar", .mime = "application/x-tar"},
        {.ext = "tif", .mime = "image/tiff"},
        {.ext = "tiff", .mime = "image/tiff"},
        {.ext = "toml", .mime = "application/toml"},
        {.ext = "ts", .mime = "video/mp2t"},
        {.ext = "ttf", .mime = "font/ttf"},
        {.ext = "txt", .mime = "text/plain"},
        {.ext = "wasm", .mime = "application/wasm"},
        {.ext = "wav", .mime = "audio/wav"},
        {.ext = "weba", .mime = "audio/webm"},
        {.ext = "webm", .mime = "video/webm"},
        {.ext = "webp", .mime = "image/webp"},
        {.ext = "woff", .mime = "font/woff"},
        {.ext = "woff2", .mime = "font/woff2"},
        {.ext = "xhtml", .mime = "application/xhtml+xml"},
        {.ext = "xml", .mime = "application/xml"},
        {.ext = "yaml", .mime = "application/yaml"},
        {.ext = "yml", .mime = "application/yaml"},
        {.ext = "zip", .mime = "application/zip"},
        {.ext = "zst", .mime = "application/zstd"},
}};

constexpr bool verify_builtin_mime_sorted() noexcept {
    for (std::size_t i = 1; i < kBuiltinMimeTypes.size(); ++i) {
        if (!(kBuiltinMimeTypes[i - 1].ext < kBuiltinMimeTypes[i].ext)) {
            return false;
        }
    }
    return true;
}

static_assert(verify_builtin_mime_sorted(), "kBuiltinMimeTypes must be strictly sorted by extension");

std::string_view extract_extension(std::string_view file_path) noexcept {
    const std::size_t slash = file_path.rfind('/');
    const std::string_view base = slash == std::string_view::npos ? file_path : file_path.substr(slash + 1);
    const std::size_t dot = base.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= base.size()) {
        return {};
    }
    return base.substr(dot + 1);
}

} // namespace

std::string_view resolve_mime_type_by_extension(std::string_view lower_ext,
                                                std::span<const runtime::StaticMimeTypeRuntime> overrides,
                                                std::string_view default_type) noexcept {
    if (lower_ext.empty() || lower_ext.size() > config::kMaxMimeExtensionLength) {
        return default_type;
    }

    if (!overrides.empty()) {
        auto it = std::lower_bound(overrides.begin(), overrides.end(), lower_ext,
                                   [](const runtime::StaticMimeTypeRuntime &entry, std::string_view key) noexcept {
                                       return entry.extension < key;
                                   });
        if (it != overrides.end() && it->extension == lower_ext) {
            return it->mime_type;
        }
    }

    const auto *builtin = std::lower_bound(
            kBuiltinMimeTypes.begin(), kBuiltinMimeTypes.end(), lower_ext,
            [](const BuiltinMimeEntry &entry, std::string_view key) noexcept { return entry.ext < key; });
    if (builtin != kBuiltinMimeTypes.end() && builtin->ext == lower_ext) {
        return builtin->mime;
    }
    return default_type;
}

std::string_view resolve_mime_type(std::string_view file_path,
                                   std::span<const runtime::StaticMimeTypeRuntime> overrides,
                                   std::string_view default_type) noexcept {
    const std::string_view raw_ext = extract_extension(file_path);
    if (raw_ext.empty() || raw_ext.size() > config::kMaxMimeExtensionLength) {
        return default_type;
    }

    char lower_buf[config::kMaxMimeExtensionLength];
    for (std::size_t i = 0; i < raw_ext.size(); ++i) {
        char ch = raw_ext[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
        lower_buf[i] = ch;
    }
    return resolve_mime_type_by_extension({lower_buf, raw_ext.size()}, overrides, default_type);
}

} // namespace fiber::lite_nginx::static_file
