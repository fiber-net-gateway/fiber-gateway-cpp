#include <fiber/http/HttpHost.h>

#include <cstddef>

namespace fiber::http {

common::IoErr http_normalize_host(std::string_view raw, std::string_view &normalized, mem::BufPool *pool,
                                  std::uint16_t *port) noexcept {
    normalized = {};
    if (port != nullptr) {
        *port = 0;
    }
    if (raw.empty()) {
        return common::IoErr::Invalid;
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
    std::size_t host_len = raw.size();
    unsigned int parsed_port = 0;
    bool needs_lowercase = false;

    for (std::size_t i = 0; i < raw.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(raw[i]);
        switch (state) {
            case State::Start:
                if (ch == '[') {
                    state = State::IpLiteral;
                    break;
                }
                state = State::Host;
                [[fallthrough]];

            case State::Host:
                if (ch >= 'A' && ch <= 'Z') {
                    needs_lowercase = true;
                    break;
                }
                if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
                    break;
                }
                switch (ch) {
                    case ':':
                        host_len = i;
                        state = State::Port;
                        break;
                    case '-':
                        break;
                    case '.':
                        if (i > 0 && dot_pos == i - 1) {
                            return common::IoErr::Invalid;
                        }
                        dot_pos = i;
                        break;
                    case '_':
                    case '~':
                    case '!':
                    case '$':
                    case '&':
                    case '\'':
                    case '(':
                    case ')':
                    case '*':
                    case '+':
                    case ',':
                    case ';':
                    case '=':
                    case '%':
                        break;
                    default:
                        return common::IoErr::Invalid;
                }
                break;

            case State::IpLiteral:
                if (ch >= 'A' && ch <= 'Z') {
                    needs_lowercase = true;
                    break;
                }
                if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
                    break;
                }
                switch (ch) {
                    case ':':
                        break;
                    case ']':
                        if (i == 1) {
                            return common::IoErr::Invalid;
                        }
                        host_len = i + 1;
                        state = State::HostEnd;
                        break;
                    case '-':
                        break;
                    case '.':
                        if (i > 0 && dot_pos == i - 1) {
                            return common::IoErr::Invalid;
                        }
                        dot_pos = i;
                        break;
                    case '_':
                    case '~':
                    case '!':
                    case '$':
                    case '&':
                    case '\'':
                    case '(':
                    case ')':
                    case '*':
                    case '+':
                    case ',':
                    case ';':
                    case '=':
                        break;
                    default:
                        return common::IoErr::Invalid;
                }
                break;

            case State::HostEnd:
                if (ch == ':') {
                    state = State::Port;
                    break;
                }
                return common::IoErr::Invalid;

            case State::Port:
                if (ch >= '0' && ch <= '9') {
                    const unsigned int digit = static_cast<unsigned int>(ch - '0');
                    if (parsed_port > 6553U || (parsed_port == 6553U && digit > 5U)) {
                        return common::IoErr::Invalid;
                    }
                    parsed_port = (parsed_port * 10U) + digit;
                    break;
                }
                return common::IoErr::Invalid;
        }
    }

    if (state == State::IpLiteral || host_len == 0) {
        return common::IoErr::Invalid;
    }

    if (dot_pos == host_len - 1) {
        --host_len;
        if (host_len == 0) {
            return common::IoErr::Invalid;
        }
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
            const unsigned char ch = static_cast<unsigned char>(raw[i]);
            buf[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : static_cast<char>(ch);
        }
        normalized = std::string_view(buf, host_len);
    }

    if (port != nullptr) {
        *port = static_cast<std::uint16_t>(parsed_port);
    }
    return common::IoErr::None;
}

} // namespace fiber::http
