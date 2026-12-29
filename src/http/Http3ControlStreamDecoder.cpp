#include <fiber/http/Http3ControlStreamDecoder.h>

#include <memory>

namespace fiber::http {

Http3ParseStatus Http3ControlStreamDecoder::parse(mem::IoBufChain &in, Http3ControlStreamEvent &event) noexcept {
    event = {};

    for (;;) {
        switch (state_) {
            case State::FrameHeader: {
                Http3ParseStatus status = parser_.frame_header.parse(in);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                header_ = parser_.frame_header.header();
                parser_.frame_header.reset();

                if (first_frame_ && header_.type != static_cast<std::uint64_t>(Http3FrameType::Settings)) {
                    return fail(Http3ErrorCode::MissingSettings);
                }
                if (!first_frame_ && header_.type == static_cast<std::uint64_t>(Http3FrameType::Settings)) {
                    return fail(Http3ErrorCode::FrameUnexpected);
                }
                first_frame_ = false;

                if (is_http2_reserved_frame_type(header_.type) ||
                    header_.type == static_cast<std::uint64_t>(Http3FrameType::Data) ||
                    header_.type == static_cast<std::uint64_t>(Http3FrameType::Headers) ||
                    header_.type == static_cast<std::uint64_t>(Http3FrameType::PushPromise)) {
                    return fail(Http3ErrorCode::FrameUnexpected);
                }
                if (header_.type == static_cast<std::uint64_t>(Http3FrameType::CancelPush)) {
                    return fail(Http3ErrorCode::IdError);
                }

                if (header_.type == static_cast<std::uint64_t>(Http3FrameType::Settings)) {
                    std::construct_at(&parser_.settings);
                    parser_.settings.start(header_.length);
                    state_ = State::Settings;
                    break;
                }

                if (header_.type == static_cast<std::uint64_t>(Http3FrameType::Goaway) ||
                    header_.type == static_cast<std::uint64_t>(Http3FrameType::MaxPushId)) {
                    std::construct_at(&parser_.varint);
                    parser_.varint.start(header_.length);
                    varint_event_type_ = header_.type == static_cast<std::uint64_t>(Http3FrameType::Goaway)
                                                 ? Http3ControlStreamEventType::Goaway
                                                 : Http3ControlStreamEventType::MaxPushId;
                    state_ = State::Varint;
                    break;
                }

                std::construct_at(&parser_.skip);
                parser_.skip.start(header_.length);
                state_ = State::Skip;
                break;
            }

            case State::Settings: {
                Http3ParseStatus status = parser_.settings.parse(in);
                if (status == Http3ParseStatus::Error) {
                    const Http3ParseError err = parser_.settings.error();
                    return fail(err.h3_error, err.io_error);
                }
                if (status != Http3ParseStatus::Done) {
                    return status;
                }

                event.type = Http3ControlStreamEventType::Settings;
                event.settings = parser_.settings.settings();
                std::construct_at(&parser_.frame_header);
                state_ = State::FrameHeader;
                return Http3ParseStatus::Done;
            }

            case State::Varint: {
                Http3ParseStatus status = parser_.varint.parse(in);
                if (status == Http3ParseStatus::Error) {
                    const Http3ParseError err = parser_.varint.error();
                    return fail(err.h3_error, err.io_error);
                }
                if (status != Http3ParseStatus::Done) {
                    return status;
                }

                event.type = varint_event_type_;
                event.id = parser_.varint.value();
                std::construct_at(&parser_.frame_header);
                varint_event_type_ = Http3ControlStreamEventType::None;
                state_ = State::FrameHeader;
                return Http3ParseStatus::Done;
            }

            case State::Skip: {
                Http3ParseStatus status = parser_.skip.parse(in);
                if (status != Http3ParseStatus::Done) {
                    return status;
                }
                std::construct_at(&parser_.frame_header);
                state_ = State::FrameHeader;
                break;
            }

            case State::Error:
                return Http3ParseStatus::Error;
        }
    }
}

void Http3ControlStreamDecoder::reset() noexcept {
    std::construct_at(&parser_.frame_header);
    header_ = {};
    error_code_ = Http3ErrorCode::GeneralProtocolError;
    io_error_ = common::IoErr::None;
    state_ = State::FrameHeader;
    varint_event_type_ = Http3ControlStreamEventType::None;
    first_frame_ = true;
}

Http3ParseStatus Http3ControlStreamDecoder::fail(Http3ErrorCode h3_error, common::IoErr io_error) noexcept {
    error_code_ = h3_error;
    io_error_ = io_error;
    state_ = State::Error;
    return Http3ParseStatus::Error;
}

} // namespace fiber::http
