#include <fiber/http/Http3Codec.h>

#include <algorithm>

#include <fiber/common/Assert.h>

namespace fiber::http {

namespace {

constexpr std::uint64_t kMaxHttp3Integer = (1ULL << 62U) - 1U;

[[nodiscard]] std::size_t decode_varint_contiguous(const std::uint8_t *data, std::size_t avail,
                                                   std::uint64_t &out) noexcept {
    if (avail == 0) {
        return 0;
    }
    const std::uint8_t first = data[0];
    const std::size_t len = std::size_t{1U} << (first >> 6U);
    if (avail < len) {
        return 0;
    }
    switch (len) {
        case 1:
            out = first & 0x3fU;
            return 1;
        case 2:
            out = (static_cast<std::uint64_t>(first & 0x3fU) << 8U) | data[1];
            return 2;
        case 4:
            out = (static_cast<std::uint64_t>(first & 0x3fU) << 24U) | (static_cast<std::uint64_t>(data[1]) << 16U) |
                  (static_cast<std::uint64_t>(data[2]) << 8U) | data[3];
            return 4;
        case 8:
            out = (static_cast<std::uint64_t>(first & 0x3fU) << 56U) | (static_cast<std::uint64_t>(data[1]) << 48U) |
                  (static_cast<std::uint64_t>(data[2]) << 40U) | (static_cast<std::uint64_t>(data[3]) << 32U) |
                  (static_cast<std::uint64_t>(data[4]) << 24U) | (static_cast<std::uint64_t>(data[5]) << 16U) |
                  (static_cast<std::uint64_t>(data[6]) << 8U) | data[7];
            return 8;
        default:
            return 0;
    }
}

[[nodiscard]] Http3ParseStatus parse_varint_into(mem::IoBufChain &in, std::uint64_t &value, std::uint8_t &target_len,
                                                 std::uint8_t &read_len) noexcept {
    if (read_len == 0) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        if (const std::size_t n = decode_varint_contiguous(buf->readable_data(), buf->readable(), value); n != 0) {
            target_len = static_cast<std::uint8_t>(n);
            read_len = static_cast<std::uint8_t>(n);
            in.consume_and_compact(n);
            return Http3ParseStatus::Done;
        }
    }

    for (;;) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t avail = buf->readable();
        std::size_t offset = 0;

        if (read_len == 0) {
            target_len = static_cast<std::uint8_t>(1U << (data[0] >> 6U));
            value = data[0] & 0x3fU;
            read_len = 1;
            offset = 1;
            if (target_len == 1) {
                in.consume_and_compact(1);
                return Http3ParseStatus::Done;
            }
        }

        const std::size_t take = std::min<std::size_t>(avail - offset, static_cast<std::size_t>(target_len - read_len));
        for (std::size_t i = 0; i < take; ++i) {
            value = (value << 8U) | data[offset + i];
        }
        read_len = static_cast<std::uint8_t>(read_len + take);
        in.consume_and_compact(offset + take);
        if (read_len == target_len) {
            return Http3ParseStatus::Done;
        }
    }
}

} // namespace

Http3ParseStatus Http3VarintParser::parse(mem::IoBufChain &in) noexcept {
    if (complete_) {
        return Http3ParseStatus::Done;
    }
    Http3ParseStatus status = parse_varint_into(in, value_, target_len_, read_len_);
    if (status == Http3ParseStatus::Done) {
        complete_ = true;
    }
    return status;
}

void Http3VarintParser::reset() noexcept {
    value_ = 0;
    target_len_ = 0;
    read_len_ = 0;
    complete_ = false;
}

Http3ParseStatus Http3FrameHeaderParser::parse(mem::IoBufChain &in) noexcept {
    if (state_ == State::Type && read_len_ == 0) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t avail = buf->readable();
        std::uint64_t type = 0;
        if (const std::size_t n1 = decode_varint_contiguous(data, avail, type); n1 != 0) {
            std::uint64_t length = 0;
            if (const std::size_t n2 = decode_varint_contiguous(data + n1, avail - n1, length); n2 != 0) {
                header_.type = type;
                header_.length = length;
                state_ = State::Done;
                in.consume_and_compact(n1 + n2);
                return Http3ParseStatus::Done;
            }
            header_.type = type;
            state_ = State::Length;
            in.consume_and_compact(n1);
        }
    }

    for (;;) {
        switch (state_) {
            case State::Type: {
                Http3ParseStatus status = parse_varint_into(in, header_.type, target_len_, read_len_);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                target_len_ = 0;
                read_len_ = 0;
                state_ = State::Length;
                break;
            }
            case State::Length: {
                Http3ParseStatus status = parse_varint_into(in, header_.length, target_len_, read_len_);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                target_len_ = 0;
                read_len_ = 0;
                state_ = State::Done;
                return Http3ParseStatus::Done;
            }
            case State::Done:
                return Http3ParseStatus::Done;
        }
    }
}

void Http3FrameHeaderParser::reset() noexcept {
    header_ = {};
    target_len_ = 0;
    read_len_ = 0;
    state_ = State::Type;
}

void Http3PayloadSkipParser::start(std::uint64_t length) noexcept {
    remaining_ = length;
    started_ = true;
}

Http3ParseStatus Http3PayloadSkipParser::parse(mem::IoBufChain &in) noexcept {
    if (!started_) {
        return Http3ParseStatus::Error;
    }
    while (remaining_ != 0) {
        const std::uint64_t available = static_cast<std::uint64_t>(in.readable_bytes());
        if (available == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint64_t take = std::min(available, remaining_);
        in.consume_and_compact(static_cast<std::size_t>(take));
        remaining_ -= take;
    }
    return Http3ParseStatus::Done;
}

void Http3PayloadSkipParser::reset() noexcept {
    remaining_ = 0;
    started_ = false;
}

void Http3FrameVarintParser::start(std::uint64_t payload_length) noexcept {
    reset();
    payload_length_ = payload_length;
    started_ = true;
}

Http3ParseStatus Http3FrameVarintParser::parse(mem::IoBufChain &in) noexcept {
    if (!started_) {
        return fail();
    }
    if (complete_) {
        return Http3ParseStatus::Done;
    }
    if (payload_length_ == 0 || payload_length_ > 8) {
        return fail();
    }

    if (read_len_ == 0) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t avail = buf->readable();
        target_len_ = static_cast<std::uint8_t>(1U << (data[0] >> 6U));
        if (target_len_ != payload_length_) {
            in.consume_and_compact(1);
            return fail();
        }
        if (avail >= payload_length_) {
            const std::size_t n = decode_varint_contiguous(data, avail, value_);
            FIBER_ASSERT(n == payload_length_);
            read_len_ = static_cast<std::uint8_t>(n);
            complete_ = true;
            in.consume_and_compact(n);
            return Http3ParseStatus::Done;
        }
        value_ = data[0] & 0x3fU;
        for (std::size_t i = 1; i < avail; ++i) {
            value_ = (value_ << 8U) | data[i];
        }
        read_len_ = static_cast<std::uint8_t>(avail);
        in.consume_and_compact(avail);
    }

    while (read_len_ < payload_length_) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t take =
                std::min<std::size_t>(buf->readable(), static_cast<std::size_t>(payload_length_ - read_len_));
        for (std::size_t i = 0; i < take; ++i) {
            value_ = (value_ << 8U) | data[i];
        }
        read_len_ = static_cast<std::uint8_t>(read_len_ + take);
        in.consume_and_compact(take);
    }

    complete_ = true;
    return Http3ParseStatus::Done;
}

void Http3FrameVarintParser::reset() noexcept {
    value_ = 0;
    payload_length_ = 0;
    io_error_ = common::IoErr::None;
    target_len_ = 0;
    read_len_ = 0;
    started_ = false;
    complete_ = false;
}

Http3ParseStatus Http3FrameVarintParser::fail(common::IoErr io_error) noexcept {
    io_error_ = io_error;
    started_ = true;
    complete_ = false;
    return Http3ParseStatus::Error;
}

void Http3SettingsParser::start(std::uint64_t payload_length) noexcept {
    reset();
    remaining_ = payload_length;
    state_ = payload_length == 0 ? State::Done : State::Id;
}

Http3ParseStatus Http3SettingsParser::parse(mem::IoBufChain &in) noexcept {
    for (;;) {
        switch (state_) {
            case State::Id: {
                if (remaining_ == 0) {
                    state_ = State::Done;
                    return Http3ParseStatus::Done;
                }
                Http3ParseStatus status = parse_limited_varint(in, id_);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                state_ = State::Value;
                break;
            }
            case State::Value: {
                if (remaining_ == 0 && !integer_started_) {
                    return fail_frame();
                }
                std::uint64_t value = 0;
                Http3ParseStatus status = parse_limited_varint(in, value);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                status = apply_setting(id_, value);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                state_ = remaining_ == 0 ? State::Done : State::Id;
                if (state_ == State::Done) {
                    return Http3ParseStatus::Done;
                }
                break;
            }
            case State::Done:
                return Http3ParseStatus::Done;
            case State::ErrorSettingsInvalid:
            case State::ErrorSettingsAlready:
            case State::ErrorFrame:
                return Http3ParseStatus::Error;
        }
    }
}

void Http3SettingsParser::reset() noexcept {
    settings_ = {};
    state_ = State::Done;
    remaining_ = 0;
    id_ = 0;
    reset_integer();
    saw_qpack_max_table_capacity_ = false;
    saw_qpack_blocked_streams_ = false;
    saw_max_field_section_size_ = false;
    saw_enable_connect_protocol_ = false;
}

Http3ParseStatus Http3SettingsParser::parse_limited_varint(mem::IoBufChain &in, std::uint64_t &out) noexcept {
    if (!integer_started_) {
        if (remaining_ == 0) {
            return fail_frame();
        }

        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t avail = buf->readable();
        const std::uint8_t target_len = static_cast<std::uint8_t>(1U << (data[0] >> 6U));
        if (remaining_ < target_len) {
            --remaining_;
            in.consume_and_compact(1);
            return fail_frame();
        }
        if (avail >= target_len) {
            const std::size_t n = decode_varint_contiguous(data, avail, out);
            FIBER_ASSERT(n == target_len);
            remaining_ -= n;
            in.consume_and_compact(n);
            reset_integer();
            return Http3ParseStatus::Done;
        }

        integer_target_len_ = target_len;
        integer_value_ = data[0] & 0x3fU;
        for (std::size_t i = 1; i < avail; ++i) {
            integer_value_ = (integer_value_ << 8U) | data[i];
        }
        integer_read_len_ = static_cast<std::uint8_t>(avail);
        integer_started_ = true;
        remaining_ -= avail;
        in.consume_and_compact(avail);
    }

    while (integer_read_len_ < integer_target_len_) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t take = std::min<std::size_t>(
                buf->readable(), static_cast<std::size_t>(integer_target_len_ - integer_read_len_));
        for (std::size_t i = 0; i < take; ++i) {
            integer_value_ = (integer_value_ << 8U) | data[i];
        }
        integer_read_len_ = static_cast<std::uint8_t>(integer_read_len_ + take);
        remaining_ -= take;
        in.consume_and_compact(take);
    }

    out = integer_value_;
    reset_integer();
    return Http3ParseStatus::Done;
}

Http3ParseStatus Http3SettingsParser::fail(common::IoErr io_error) noexcept {
    FIBER_ASSERT(io_error == common::IoErr::Invalid || io_error == common::IoErr::Already);
    state_ = io_error == common::IoErr::Already ? State::ErrorSettingsAlready : State::ErrorSettingsInvalid;
    return Http3ParseStatus::Error;
}

Http3ParseStatus Http3SettingsParser::fail_frame() noexcept {
    // RFC 9114 section 7.1: a payload that ends before its identified fields is H3_FRAME_ERROR.
    state_ = State::ErrorFrame;
    return Http3ParseStatus::Error;
}

Http3ParseStatus Http3SettingsParser::apply_setting(std::uint64_t id, std::uint64_t value) noexcept {
    // RFC 9114 section 7.2.4.1: HTTP/2 setting identifiers 0x02-0x05 are reserved.
    if (id >= 0x02U && id <= 0x05U) {
        return fail();
    }
    switch (static_cast<Http3SettingId>(id)) {
        case Http3SettingId::QpackMaxTableCapacity:
            if (saw_qpack_max_table_capacity_) {
                return fail(common::IoErr::Already);
            }
            saw_qpack_max_table_capacity_ = true;
            settings_.qpack_max_table_capacity = value;
            return Http3ParseStatus::Done;
        case Http3SettingId::QpackBlockedStreams:
            if (saw_qpack_blocked_streams_) {
                return fail(common::IoErr::Already);
            }
            saw_qpack_blocked_streams_ = true;
            settings_.qpack_blocked_streams = value;
            return Http3ParseStatus::Done;
        case Http3SettingId::MaxFieldSectionSize:
            if (saw_max_field_section_size_) {
                return fail(common::IoErr::Already);
            }
            saw_max_field_section_size_ = true;
            settings_.max_field_section_size = value;
            return Http3ParseStatus::Done;
        case Http3SettingId::EnableConnectProtocol:
            if (saw_enable_connect_protocol_ || value > 1) {
                return fail(common::IoErr::Already);
            }
            saw_enable_connect_protocol_ = true;
            settings_.enable_connect_protocol = value == 1;
            return Http3ParseStatus::Done;
        default:
            return Http3ParseStatus::Done;
    }
}

void Http3SettingsParser::reset_integer() noexcept {
    integer_value_ = 0;
    integer_target_len_ = 0;
    integer_read_len_ = 0;
    integer_started_ = false;
}

void Http3QpackPrefixIntParser::start(std::uint8_t first, std::uint8_t prefix_bits) noexcept {
    FIBER_ASSERT(prefix_bits > 0 && prefix_bits < 8);
    reset();
    const std::uint64_t prefix_max = (1ULL << prefix_bits) - 1ULL;
    value_ = first & prefix_max;
    started_ = true;
    complete_ = value_ < prefix_max;
}

Http3ParseStatus Http3QpackPrefixIntParser::parse(mem::IoBufChain &in) noexcept {
    if (!started_) {
        return fail();
    }
    if (complete_) {
        return Http3ParseStatus::Done;
    }

    for (;;) {
        mem::IoBuf *buf = in.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            return Http3ParseStatus::NeedMore;
        }
        const std::uint8_t *data = buf->readable_data();
        const std::size_t avail = buf->readable();
        std::size_t consumed = 0;
        while (consumed < avail) {
            const std::uint8_t byte = data[consumed++];
            const std::uint64_t chunk = byte & 0x7fU;
            if (shift_ >= 63U && chunk != 0) {
                in.consume_and_compact(consumed);
                return fail();
            }
            if (shift_ > 56U && (byte & 0x80U) != 0) {
                in.consume_and_compact(consumed);
                return fail();
            }

            const std::uint64_t contribution = chunk << shift_;
            if (contribution > kMaxHttp3Integer || value_ > kMaxHttp3Integer - contribution) {
                in.consume_and_compact(consumed);
                return fail();
            }
            value_ += contribution;
            if ((byte & 0x80U) == 0) {
                in.consume_and_compact(consumed);
                complete_ = true;
                return Http3ParseStatus::Done;
            }
            if (shift_ > 56U) {
                in.consume_and_compact(consumed);
                return fail();
            }
            shift_ = static_cast<std::uint8_t>(shift_ + 7U);
        }
        in.consume_and_compact(consumed);
    }
}

void Http3QpackPrefixIntParser::reset() noexcept {
    value_ = 0;
    io_error_ = common::IoErr::None;
    shift_ = 0;
    started_ = false;
    complete_ = false;
}

Http3ParseStatus Http3QpackPrefixIntParser::fail(common::IoErr io_error) noexcept {
    io_error_ = io_error;
    started_ = true;
    complete_ = false;
    return Http3ParseStatus::Error;
}

} // namespace fiber::http
