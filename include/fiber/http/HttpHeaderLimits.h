#ifndef FIBER_HTTP_HTTP_HEADER_LIMITS_H
#define FIBER_HTTP_HTTP_HEADER_LIMITS_H

#include <cstddef>
#include <cstdint>

namespace fiber::http {

inline constexpr std::size_t kDefaultHttp1HeaderInitSize = static_cast<std::size_t>(8 * 1024);
inline constexpr std::size_t kDefaultHttp1HeaderLargeNum = 4;
inline constexpr std::size_t kDefaultMaxHeaderFieldSize = static_cast<std::size_t>(32 * 1024);
inline constexpr std::size_t kDefaultMaxHeaderListSize =
        kDefaultHttp1HeaderInitSize + (kDefaultHttp1HeaderLargeNum * kDefaultMaxHeaderFieldSize);
inline constexpr std::size_t kHttpHeaderFieldOverhead = 32;

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP_HEADER_LIMITS_H
