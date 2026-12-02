#include <fiber/common/json/JsonEncode.h>

#include <fiber/common/util/Base64.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <limits>
#include <new>
#include <string>
#include <system_error>

namespace fiber::json {
namespace {

bool is_valid_utf8(const unsigned char *data, size_t len) noexcept {
    size_t i = 0;
    while (i < len) {
        unsigned char c = data[i];
        if (c < 0x80) {
            i += 1;
            continue;
        }
        if ((c & 0xE0) == 0xC0) {
            if (i + 1 >= len) {
                return false;
            }
            unsigned char c1 = data[i + 1];
            if ((c1 & 0xC0) != 0x80) {
                return false;
            }
            uint32_t code = ((c & 0x1F) << 6) | (c1 & 0x3F);
            if (code < 0x80) {
                return false;
            }
            i += 2;
            continue;
        }
        if ((c & 0xF0) == 0xE0) {
            if (i + 2 >= len) {
                return false;
            }
            unsigned char c1 = data[i + 1];
            unsigned char c2 = data[i + 2];
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) {
                return false;
            }
            uint32_t code = ((c & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F);
            if (code < 0x800) {
                return false;
            }
            if (code >= 0xD800 && code <= 0xDFFF) {
                return false;
            }
            i += 3;
            continue;
        }
        if ((c & 0xF8) == 0xF0) {
            if (i + 3 >= len) {
                return false;
            }
            unsigned char c1 = data[i + 1];
            unsigned char c2 = data[i + 2];
            unsigned char c3 = data[i + 3];
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) {
                return false;
            }
            uint32_t code = ((c & 0x07) << 18) | ((c1 & 0x3F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F);
            if (code < 0x10000 || code > 0x10FFFF) {
                return false;
            }
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

} // namespace

CallbackSink::CallbackSink(PrintCallback cb, void *ctx) noexcept : callback_(cb), ctx_(ctx) {}

bool CallbackSink::write(const char *data, size_t len) noexcept {
    if (!callback_) {
        return false;
    }
    return callback_(ctx_, data, len) == 0;
}

bool StringSink::write(const char *data, size_t len) noexcept {
    try {
        out_.append(data, len);
    } catch (const std::bad_alloc &) {
        out_of_memory_ = true;
        return false;
    }
    return true;
}

Generator::Generator(OutputSink &sink) noexcept : sink_(sink) { clear(); }

void Generator::clear() noexcept {
    sink_.reset();
    depth_ = 1;
    bytes_written_ = 0;
    state_stack_[0] = State::Start;
}

void Generator::set_option(Option opt, bool enabled) noexcept {
    uint32_t bit = static_cast<uint32_t>(opt);
    if (enabled) {
        options_ |= bit;
    } else {
        options_ &= ~bit;
    }
}

bool Generator::set_indent_string(std::string_view indent) noexcept {
    try {
        indent_string_.assign(indent);
    } catch (const std::bad_alloc &) {
        return false;
    }
    set_option(Option::IndentString, true);
    return true;
}

Generator::State Generator::get_state() const noexcept { return current_state(); }

Generator::Result Generator::map_open() noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    result = append('{');
    if (result != Result::OK) {
        return result;
    }
    return push(State::MapStart);
}

Generator::Result Generator::map_close() noexcept {
    State state = current_state();
    if (state != State::MapStart && state != State::MapKey) {
        return set_error(Result::ErrorState);
    }
    if (has_option(Option::Beauty) && state == State::MapKey && depth_ >= 2) {
        Result result = append('\n');
        if (result != Result::OK) {
            return result;
        }
        result = append_indent(depth_ - 2);
        if (result != Result::OK) {
            return result;
        }
    }
    Result result = append('}');
    if (result != Result::OK) {
        return result;
    }
    result = pop();
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::array_open() noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    result = append('[');
    if (result != Result::OK) {
        return result;
    }
    return push(State::ArrayStart);
}

Generator::Result Generator::array_close() noexcept {
    State state = current_state();
    if (state != State::ArrayStart && state != State::InArray) {
        return set_error(Result::ErrorState);
    }
    if (has_option(Option::Beauty) && state == State::InArray && depth_ >= 2) {
        Result result = append('\n');
        if (result != Result::OK) {
            return result;
        }
        result = append_indent(depth_ - 2);
        if (result != Result::OK) {
            return result;
        }
    }
    Result result = append(']');
    if (result != Result::OK) {
        return result;
    }
    result = pop();
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::string(const char *str, size_t len) noexcept {
    State state = current_state();
    if (state == State::MapStart || state == State::MapKey) {
        Result result = prefix_for_key();
        if (result != Result::OK) {
            return result;
        }
        result = write_string(str, len);
        if (result != Result::OK) {
            return result;
        }
        return finish_key();
    }
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    result = write_string(str, len);
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::string(const std::string &str) noexcept { return string(str.data(), str.size()); }

Generator::Result Generator::string_begin() noexcept {
    const State state = current_state();
    const bool key = state == State::MapStart || state == State::MapKey;
    Result result = key ? prefix_for_key() : prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    result = append('\"');
    if (result != Result::OK) {
        return result;
    }
    enter_piece(key ? State::InKeyString : State::InValueString);
    return Result::OK;
}

Generator::Result Generator::string_append(const char *str, size_t len) noexcept {
    const State state = current_state();
    if (state != State::InKeyString && state != State::InValueString) {
        return set_error(Result::ErrorState);
    }
    if (!str && len > 0) {
        return set_error(Result::InvalidString);
    }
    if (has_option(Option::ValidateUtf8) && !is_valid_utf8(reinterpret_cast<const unsigned char *>(str), len)) {
        return set_error(Result::InvalidString);
    }
    return write_string_content(str, len);
}

Generator::Result Generator::string_end() noexcept {
    const State state = current_state();
    if (state != State::InKeyString && state != State::InValueString) {
        return set_error(Result::ErrorState);
    }
    const Result result = append('\"');
    if (result != Result::OK) {
        return result;
    }
    depth_ -= 1;
    return state == State::InKeyString ? finish_key() : finish_value();
}

Generator::Result Generator::binary(const std::uint8_t *data, size_t len) noexcept {
    if (!data && len > 0) {
        return set_error(Result::InvalidString);
    }
    Result result = binary_begin();
    if (result != Result::OK) {
        return result;
    }
    result = binary_append(data, len);
    if (result != Result::OK) {
        return result;
    }
    return binary_end();
}

Generator::Result Generator::binary_begin() noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    result = append('\"');
    if (result != Result::OK) {
        return result;
    }
    enter_piece(State::InBinary);
    return Result::OK;
}

Generator::Result Generator::binary_append(const std::uint8_t *data, size_t len) noexcept {
    if (current_state() != State::InBinary) {
        return set_error(Result::ErrorState);
    }
    if (!data && len > 0) {
        return set_error(Result::InvalidString);
    }
    // Whole 3-byte groups per chunk, so '=' padding can only land in the last one.
    constexpr size_t kChunkBytes = size_t{3} * 256;
    char encoded[fiber::util::base64_encoded_size(kChunkBytes)];
    for (size_t pos = 0; pos < len; pos += kChunkBytes) {
        const size_t chunk = std::min(kChunkBytes, len - pos);
        fiber::util::base64_encode_into(data + pos, chunk, encoded);
        // Not append(): EscapeSolidus applies to the '/' of the base64 alphabet.
        const Result result = write_string_content(encoded, fiber::util::base64_encoded_size(chunk));
        if (result != Result::OK) {
            return result;
        }
    }
    if (len % 3 != 0) {
        current_state() = State::InBinaryTail;
    }
    return Result::OK;
}

Generator::Result Generator::binary_end() noexcept {
    const State state = current_state();
    if (state != State::InBinary && state != State::InBinaryTail) {
        return set_error(Result::ErrorState);
    }
    const Result result = append('\"');
    if (result != Result::OK) {
        return result;
    }
    depth_ -= 1;
    return finish_value();
}

Generator::Result Generator::integer(int64_t value) noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    char buf[32];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
    if (ec != std::errc()) {
        return set_error(Result::InvalidValue);
    }
    result = append(buf, static_cast<size_t>(ptr - buf));
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::uinteger(uint64_t value) noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    char buf[32];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
    if (ec != std::errc()) {
        return set_error(Result::InvalidValue);
    }
    result = append(buf, static_cast<size_t>(ptr - buf));
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::double_value(double value) noexcept {
    if (!std::isfinite(value)) {
        return set_error(Result::InvalidValue);
    }
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    char buf[64];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value, std::chars_format::general,
                                   std::numeric_limits<double>::max_digits10);
    if (ec != std::errc()) {
        return set_error(Result::InvalidValue);
    }
    result = append(buf, static_cast<size_t>(ptr - buf));
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::bool_value(bool value) noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    if (value) {
        result = append("true", 4);
    } else {
        result = append("false", 5);
    }
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

Generator::Result Generator::null_value() noexcept {
    Result result = prefix_for_value();
    if (result != Result::OK) {
        return result;
    }
    result = append("null", 4);
    if (result != Result::OK) {
        return result;
    }
    return finish_value();
}

bool Generator::has_option(Option opt) const noexcept { return (options_ & static_cast<uint32_t>(opt)) != 0; }

Generator::Result Generator::append(const char *data, size_t len) noexcept {
    if (len == 0) {
        return Result::OK;
    }
    if (!data) {
        return set_error(Result::ErrorState);
    }
    if (!sink_.write(data, len)) {
        return set_error(Result::ErrorState);
    }
    bytes_written_ += len;
    return Result::OK;
}

Generator::Result Generator::append(char ch) noexcept { return append(&ch, 1); }

Generator::Result Generator::append_indent(size_t level) noexcept {
    if (indent_string_.empty()) {
        return Result::OK;
    }
    for (size_t i = 0; i < level; ++i) {
        Result result = append(indent_string_.data(), indent_string_.size());
        if (result != Result::OK) {
            return result;
        }
    }
    return Result::OK;
}

Generator::Result Generator::prefix_for_value() noexcept {
    State state = current_state();
    if (state == State::Error) {
        return Result::ErrorState;
    }
    if (state == State::Complete) {
        return Result::GenerateComplete;
    }
    if (state == State::MapStart || state == State::MapKey) {
        return set_error(Result::KeysMustBeString);
    }
    if (state == State::InKeyString || state == State::InValueString || state == State::InBinary ||
        state == State::InBinaryTail) {
        return set_error(Result::ErrorState);
    }
    if (state == State::ArrayStart) {
        if (has_option(Option::Beauty)) {
            Result result = append('\n');
            if (result != Result::OK) {
                return result;
            }
            return append_indent(depth_ - 1);
        }
    } else if (state == State::InArray) {
        Result result = append(',');
        if (result != Result::OK) {
            return result;
        }
        if (has_option(Option::Beauty)) {
            result = append('\n');
            if (result != Result::OK) {
                return result;
            }
            return append_indent(depth_ - 1);
        }
    }
    return Result::OK;
}

Generator::Result Generator::prefix_for_key() noexcept {
    State state = current_state();
    if (state == State::Error) {
        return Result::ErrorState;
    }
    if (state == State::Complete) {
        return Result::GenerateComplete;
    }
    if (state == State::MapStart) {
        if (has_option(Option::Beauty)) {
            Result result = append('\n');
            if (result != Result::OK) {
                return result;
            }
            return append_indent(depth_ - 1);
        }
        return Result::OK;
    }
    if (state == State::MapKey) {
        Result result = append(',');
        if (result != Result::OK) {
            return result;
        }
        if (has_option(Option::Beauty)) {
            result = append('\n');
            if (result != Result::OK) {
                return result;
            }
            return append_indent(depth_ - 1);
        }
        return Result::OK;
    }
    return set_error(Result::ErrorState);
}

Generator::Result Generator::write_string(const char *str, size_t len) noexcept {
    if (!str && len > 0) {
        return set_error(Result::InvalidString);
    }
    if (has_option(Option::ValidateUtf8)) {
        if (!is_valid_utf8(reinterpret_cast<const unsigned char *>(str), len)) {
            return set_error(Result::InvalidString);
        }
    }
    Result result = append('\"');
    if (result != Result::OK) {
        return result;
    }
    result = write_string_content(str, len);
    if (result != Result::OK) {
        return result;
    }
    return append('\"');
}

Generator::Result Generator::write_string_content(const char *str, size_t len) noexcept {
    if (!str && len > 0) {
        return set_error(Result::InvalidString);
    }
    const bool escape_solidus = has_option(Option::EscapeSolidus);
    const unsigned char *data = reinterpret_cast<const unsigned char *>(str);
    size_t run_start = 0;
    for (size_t i = 0; i < len; ++i) {
        const unsigned char ch = data[i];
        if (ch >= 0x20 && ch != '\"' && ch != '\\' && (ch != '/' || !escape_solidus)) {
            continue;
        }
        Result result = append(str + run_start, i - run_start);
        if (result != Result::OK) {
            return result;
        }
        result = write_escape(ch);
        if (result != Result::OK) {
            return result;
        }
        run_start = i + 1;
    }
    return append(str + run_start, len - run_start);
}

Generator::Result Generator::write_escape(unsigned char ch) noexcept {
    switch (ch) {
        case '\"':
            return append("\\\"", 2);
        case '\\':
            return append("\\\\", 2);
        case '\b':
            return append("\\b", 2);
        case '\f':
            return append("\\f", 2);
        case '\n':
            return append("\\n", 2);
        case '\r':
            return append("\\r", 2);
        case '\t':
            return append("\\t", 2);
        case '/':
            return append("\\/", 2);
        default: {
            char buf[6] = {'\\', 'u', '0', '0', '0', '0'};
            const char *hex = "0123456789ABCDEF";
            buf[4] = hex[(ch >> 4) & 0x0F];
            buf[5] = hex[ch & 0x0F];
            return append(buf, sizeof(buf));
        }
    }
}

Generator::Result Generator::finish_key() noexcept {
    const Result result = has_option(Option::Beauty) ? append(": ", 2) : append(':');
    if (result != Result::OK) {
        return result;
    }
    current_state() = State::MapValue;
    return Result::OK;
}

Generator::Result Generator::finish_value() noexcept {
    State &state = current_state();
    switch (state) {
        case State::Start:
            state = State::Complete;
            return Result::OK;
        case State::MapValue:
            state = State::MapKey;
            return Result::OK;
        case State::ArrayStart:
        case State::InArray:
            state = State::InArray;
            return Result::OK;
        case State::Complete:
            return Result::GenerateComplete;
        case State::Error:
            return Result::ErrorState;
        case State::MapStart:
        case State::MapKey:
            return set_error(Result::KeysMustBeString);
        case State::InKeyString:
        case State::InValueString:
        case State::InBinary:
        case State::InBinaryTail:
            break;
    }
    return set_error(Result::ErrorState);
}

Generator::Result Generator::push(State state) noexcept {
    if (depth_ >= MAX_STACK) {
        return set_error(Result::MaxDepthExceeded);
    }
    state_stack_[depth_] = state;
    depth_ += 1;
    return Result::OK;
}

Generator::Result Generator::pop() noexcept {
    if (depth_ <= 1) {
        return set_error(Result::ErrorState);
    }
    depth_ -= 1;
    return Result::OK;
}

void Generator::enter_piece(State state) noexcept {
    state_stack_[depth_] = state;
    depth_ += 1;
}

Generator::Result Generator::set_error(Result result) noexcept {
    current_state() = State::Error;
    return result;
}

Generator::State &Generator::current_state() noexcept { return state_stack_[depth_ - 1]; }

const Generator::State &Generator::current_state() const noexcept { return state_stack_[depth_ - 1]; }

} // namespace fiber::json
