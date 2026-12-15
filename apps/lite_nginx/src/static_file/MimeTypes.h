#ifndef FIBER_LITE_NGINX_STATIC_FILE_MIME_TYPES_H
#define FIBER_LITE_NGINX_STATIC_FILE_MIME_TYPES_H

#include <span>
#include <string_view>

#include "../runtime/RuntimeConfig.h"

namespace fiber::lite_nginx::static_file {

[[nodiscard]] std::string_view resolve_mime_type_by_extension(std::string_view lower_ext,
                                                              std::span<const runtime::StaticMimeTypeRuntime> overrides,
                                                              std::string_view default_type) noexcept;

[[nodiscard]] std::string_view resolve_mime_type(std::string_view file_path,
                                                 std::span<const runtime::StaticMimeTypeRuntime> overrides,
                                                 std::string_view default_type) noexcept;

} // namespace fiber::lite_nginx::static_file

#endif // FIBER_LITE_NGINX_STATIC_FILE_MIME_TYPES_H
