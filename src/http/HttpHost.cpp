#include <fiber/http/HttpHost.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace fiber::http {

namespace {

enum HostCharFlags : std::uint8_t {
    kHostInvalid = 0,
    kHostRegName = 1U << 0U,
    kHostIpLiteral = 1U << 1U,
    kHostUpper = 1U << 2U,
};

inline constexpr std::array<std::uint8_t, 256> kHostCharTable = []() consteval {
    std::array<std::uint8_t, 256> table{};
    for (unsigned char ch = 'a'; ch <= 'z'; ++ch) {
        table[ch] = kHostRegName | kHostIpLiteral;
    }
    for (unsigned char ch = 'A'; ch <= 'Z'; ++ch) {
        table[ch] = kHostRegName | kHostIpLiteral | kHostUpper;
    }
    for (unsigned char ch = '0'; ch <= '9'; ++ch) {
        table[ch] = kHostRegName | kHostIpLiteral;
    }
    constexpr std::string_view kShared = "-_~!$&'()*+,;=";
    for (char ch: kShared) {
        table[static_cast<unsigned char>(ch)] = kHostRegName | kHostIpLiteral;
    }
    table[static_cast<unsigned char>('%')] = kHostRegName;
    table[static_cast<unsigned char>(':')] = kHostIpLiteral;
    return table;
}();

[[nodiscard]] bool parse_host(std::string_view raw, std::size_t &host_len, std::uint16_t &parsed_port,
                              bool &needs_lowercase) noexcept {
    if (raw.empty()) {
        return false;
    }

    enum class State : std::uint8_t {
        Start = 0,
        Host,
        IpLiteral,
        HostEnd,
        Port,
    };

    State state = State::Start;
    std::size_t dot_pos = raw.size();
    host_len = raw.size();
    unsigned int port_acc = 0;
    needs_lowercase = false;

    for (std::size_t i = 0; i < raw.size(); ++i) {
        const auto ch = static_cast<unsigned char>(raw[i]);
        switch (state) {
            case State::Start:
                if (ch == '[') {
                    state = State::IpLiteral;
                    break;
                }
                state = State::Host;
                [[fallthrough]];

            case State::Host: {
                const std::uint8_t flags = kHostCharTable[ch];
                if ((flags & kHostRegName) != 0U) {
                    if ((flags & kHostUpper) != 0U) {
                        needs_lowercase = true;
                    }
                    break;
                }
                if (ch == '.') {
                    if (i > 0 && dot_pos == i - 1) {
                        return false;
                    }
                    dot_pos = i;
                    break;
                }
                if (ch == ':') {
                    host_len = i;
                    state = State::Port;
                    break;
                }
                return false;
            }

            case State::IpLiteral: {
                const std::uint8_t flags = kHostCharTable[ch];
                if ((flags & kHostIpLiteral) != 0U) {
                    if ((flags & kHostUpper) != 0U) {
                        needs_lowercase = true;
                    }
                    break;
                }
                if (ch == '.') {
                    if (i > 0 && dot_pos == i - 1) {
                        return false;
                    }
                    dot_pos = i;
                    break;
                }
                if (ch == ']') {
                    if (i == 1) {
                        return false;
                    }
                    host_len = i + 1;
                    state = State::HostEnd;
                    break;
                }
                return false;
            }

            case State::HostEnd:
                if (ch == ':') {
                    state = State::Port;
                    break;
                }
                return false;

            case State::Port:
                if (ch >= '0' && ch <= '9') {
                    const unsigned int digit = static_cast<unsigned int>(ch - '0');
                    if (port_acc > 6553U || (port_acc == 6553U && digit > 5U)) {
                        return false;
                    }
                    port_acc = (port_acc * 10U) + digit;
                    break;
                }
                return false;
        }
    }

    if (state == State::IpLiteral || host_len == 0) {
        return false;
    }

    if (dot_pos == host_len - 1) {
        --host_len;
        if (host_len == 0) {
            return false;
        }
    }

    parsed_port = static_cast<std::uint16_t>(port_acc);
    return true;
}

} // namespace

bool http_validate_host(std::string_view raw) noexcept {
    std::size_t host_len = 0;
    std::uint16_t parsed_port = 0;
    bool needs_lowercase = false;
    return parse_host(raw, host_len, parsed_port, needs_lowercase);
}

common::IoErr http_normalize_host(std::string_view raw, std::string_view &normalized, mem::BufPool *pool,
                                  std::uint16_t *port) noexcept {
    normalized = {};
    if (port != nullptr) {
        *port = 0;
    }

    std::size_t host_len = 0;
    std::uint16_t parsed_port = 0;
    bool needs_lowercase = false;
    if (!parse_host(raw, host_len, parsed_port, needs_lowercase)) {
        return common::IoErr::Invalid;
    }

    if (!needs_lowercase) {
        normalized = raw.substr(0, host_len);
    } else {
        if (pool == nullptr) {
            return common::IoErr::NoMem;
        }
        auto *buf = static_cast<char *>(pool->alloc(host_len, alignof(char)));
        if (buf == nullptr) {
            return common::IoErr::NoMem;
        }
        for (std::size_t i = 0; i < host_len; ++i) {
            const auto ch = static_cast<unsigned char>(raw[i]);
            buf[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : static_cast<char>(ch);
        }
        normalized = std::string_view(buf, host_len);
    }

    if (port != nullptr) {
        *port = parsed_port;
    }
    return common::IoErr::None;
}

} // namespace fiber::http
