#include <algorithm>
#include <charconv>
#include <cstdint>
#include <deque>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/common/IoError.h>
#include <fiber/http/Http2HpackDecoder.h>
#include <fiber/http/Http2HpackEncoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include "http/Huffman.h"

namespace {

int hex_nibble(char ch) noexcept {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    if (ch >= 'A' && ch <= 'F') {
        return 10 + (ch - 'A');
    }
    return -1;
}

bool hex_decode(std::string_view hex, std::vector<std::uint8_t> &out) {
    out.clear();
    if (hex == "-") {
        return true;
    }
    if ((hex.size() & 1U) != 0U) {
        return false;
    }
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hex_nibble(hex[i]);
        const int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool hex_decode_str(std::string_view hex, std::string &out) {
    std::vector<std::uint8_t> bytes;
    if (!hex_decode(hex, bytes)) {
        return false;
    }
    out.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    return true;
}

std::string hex_encode(const std::uint8_t *data, std::size_t len) {
    if (len == 0) {
        return "-";
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4U) & 0x0fU];
        out[(i * 2) + 1] = kHex[data[i] & 0x0fU];
    }
    return out;
}

std::string hex_encode_str(std::string_view text) {
    return hex_encode(reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
}

struct DecodedHeader {
    std::string name;
    std::string value;
};

using DecodeStatus = fiber::http::Http2HpackDecoder::DecodeStatus;

std::string_view decode_status_name(DecodeStatus status) noexcept {
    switch (status) {
        case DecodeStatus::Ok:
            return "Ok";
        case DecodeStatus::CompressionError:
            return "CompressionError";
        case DecodeStatus::LimitExceeded:
            return "LimitExceeded";
        case DecodeStatus::NoMem:
            return "NoMem";
    }
    return "Unknown";
}

struct ProbeDecoderSink {
    static DecodeStatus on_indexed_field(void *ctx,
                                         const fiber::http::Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<ProbeDecoderSink *>(ctx);
        self->headers.push_back({.name = std::string(entry.name), .value = std::string(entry.value)});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_indexed_name(void *ctx,
                                        const fiber::http::Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<ProbeDecoderSink *>(ctx);
        self->names.emplace_back(entry.name);
        self->pending_name = self->names.back();
        self->pending_name_hash = entry.name_hash;
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<ProbeDecoderSink *>(ctx);
        self->names.emplace_back(reinterpret_cast<const char *>(data), len);
        self->pending_name = self->names.back();
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<ProbeDecoderSink *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }
        self->names.emplace_back(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        const auto res = fiber::http::hpack_huffman_decode(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->names.back().data()), decoded_len, true);
        if (res.code != fiber::http::HpackHuffmanCode::Ok || res.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
        self->pending_name = self->names.back();
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len,
                                     fiber::http::Http2HpackDecoder::FieldView *out) noexcept {
        auto *self = static_cast<ProbeDecoderSink *>(ctx);
        self->values.emplace_back(reinterpret_cast<const char *>(data), len);
        std::string_view value = self->values.back();
        if (out != nullptr) {
            out->name = self->pending_name;
            out->name_hash = self->pending_name_hash;
            out->value = value;
        }
        self->headers.push_back({.name = std::string(self->pending_name), .value = std::string(value)});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_huffman(void *ctx, const std::uint8_t *data, std::size_t len,
                                         fiber::http::Http2HpackDecoder::FieldView *out) noexcept {
        auto *self = static_cast<ProbeDecoderSink *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }
        self->values.emplace_back(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        const auto res = fiber::http::hpack_huffman_decode(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->values.back().data()), decoded_len, true);
        if (res.code != fiber::http::HpackHuffmanCode::Ok || res.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
        std::string_view value = self->values.back();
        if (out != nullptr) {
            out->name = self->pending_name;
            out->name_hash = self->pending_name_hash;
            out->value = value;
        }
        self->headers.push_back({.name = std::string(self->pending_name), .value = std::string(value)});
        return DecodeStatus::Ok;
    }

    static const fiber::http::Http2HpackDecoder::Ops &ops() noexcept {
        static const fiber::http::Http2HpackDecoder::Ops kOps{
                .on_indexed_field = &ProbeDecoderSink::on_indexed_field,
                .on_indexed_name = &ProbeDecoderSink::on_indexed_name,
                .on_name_raw = &ProbeDecoderSink::on_name_raw,
                .on_name_huffman = &ProbeDecoderSink::on_name_huffman,
                .on_value_raw = &ProbeDecoderSink::on_value_raw,
                .on_value_huffman = &ProbeDecoderSink::on_value_huffman,
        };
        return kOps;
    }

    void reset_block() {
        headers.clear();
        names.clear();
        values.clear();
        pending_name = {};
        pending_name_hash = 0;
    }

    std::vector<DecodedHeader> headers;
    std::deque<std::string> names;
    std::deque<std::string> values;
    std::string_view pending_name;
    std::uint64_t pending_name_hash = 0;
};

struct VectorEncoderOutput {
    static fiber::common::IoErr acquire(void *ctx, std::size_t min_bytes, std::uint8_t *&dst,
                                        std::size_t &len) noexcept {
        auto *self = static_cast<VectorEncoderOutput *>(ctx);
        if (self->buf.size() - self->used < min_bytes) {
            const std::size_t grow = std::max({min_bytes, self->buf.size(), std::size_t{256}});
            self->buf.resize(self->used + grow);
        }
        dst = self->buf.data() + self->used;
        len = self->buf.size() - self->used;
        return fiber::common::IoErr::None;
    }

    static void commit(void *ctx, std::size_t written) noexcept {
        auto *self = static_cast<VectorEncoderOutput *>(ctx);
        self->used += written;
    }

    static const fiber::http::Http2HpackEncoder::OutputOps &ops() noexcept {
        static const fiber::http::Http2HpackEncoder::OutputOps kOps{
                .acquire = &VectorEncoderOutput::acquire,
                .commit = &VectorEncoderOutput::commit,
        };
        return kOps;
    }

    std::vector<std::uint8_t> buf;
    std::size_t used = 0;
};

template<typename T>
std::optional<T> parse_uint(std::string_view text) noexcept {
    if (text.empty()) {
        return std::nullopt;
    }
    T val{};
    auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), val);
    if (ec != std::errc{} || ptr != text.data() + text.size()) {
        return std::nullopt;
    }
    return val;
}

bool handle_decode_cmd(std::uint32_t max_table_size, std::size_t block_count) {
    std::vector<std::vector<std::uint8_t>> wire_blocks;
    wire_blocks.reserve(block_count);
    for (std::size_t i = 0; i < block_count; ++i) {
        std::string line;
        if (!std::getline(std::cin, line)) {
            return false;
        }
        std::vector<std::uint8_t> bytes;
        if (!hex_decode(line, bytes)) {
            std::cout << "ERR " << i << " InvalidHex\n" << std::flush;
            return true;
        }
        wire_blocks.push_back(std::move(bytes));
    }

    fiber::http::Http2HpackDecoder decoder;
    if (!decoder.init(max_table_size, 1024U * 1024U)) {
        std::cout << "ERR 0 InitFailed\n" << std::flush;
        return true;
    }

    std::vector<std::vector<DecodedHeader>> decoded_blocks;
    decoded_blocks.reserve(block_count);
    ProbeDecoderSink sink;
    for (std::size_t i = 0; i < block_count; ++i) {
        sink.reset_block();
        decoder.begin_block(&sink, &ProbeDecoderSink::ops());
        const auto &wire = wire_blocks[i];
        static const std::uint8_t kEmpty = 0;
        const std::uint8_t *ptr = wire.empty() ? &kEmpty : wire.data();
        const auto status = decoder.decode(ptr, wire.size(), true);
        if (status != DecodeStatus::Ok || !decoder.block_complete()) {
            std::cout << "ERR " << i << ' ' << decode_status_name(status) << '\n' << std::flush;
            return true;
        }
        decoded_blocks.push_back(std::move(sink.headers));
    }

    std::cout << "OK " << decoded_blocks.size() << '\n';
    for (const auto &block: decoded_blocks) {
        std::cout << block.size() << '\n';
        for (const auto &hdr: block) {
            std::cout << hex_encode_str(hdr.name) << ' ' << hex_encode_str(hdr.value) << '\n';
        }
    }
    std::cout << std::flush;
    return true;
}

bool handle_encode_cmd(std::size_t block_count) {
    std::vector<std::vector<DecodedHeader>> input_blocks;
    input_blocks.reserve(block_count);
    for (std::size_t i = 0; i < block_count; ++i) {
        std::string count_line;
        if (!std::getline(std::cin, count_line)) {
            return false;
        }
        auto field_count = parse_uint<std::size_t>(count_line);
        if (!field_count) {
            return false;
        }
        std::vector<DecodedHeader> fields;
        fields.reserve(*field_count);
        for (std::size_t j = 0; j < *field_count; ++j) {
            std::string pair_line;
            if (!std::getline(std::cin, pair_line)) {
                return false;
            }
            const std::size_t sp = pair_line.find(' ');
            if (sp == std::string::npos) {
                return false;
            }
            DecodedHeader hdr;
            if (!hex_decode_str(std::string_view(pair_line).substr(0, sp), hdr.name) ||
                !hex_decode_str(std::string_view(pair_line).substr(sp + 1), hdr.value)) {
                std::cout << "ERR " << i << " InvalidHex\n" << std::flush;
                return true;
            }
            fields.push_back(std::move(hdr));
        }
        input_blocks.push_back(std::move(fields));
    }

    fiber::http::Http2HpackEncoder::Options enc_opts{};
    enc_opts.max_string_size = 1024U * 1024U;
    fiber::http::Http2HpackEncoder encoder(enc_opts);

    std::vector<std::string> encoded_hex;
    encoded_hex.reserve(block_count);
    for (std::size_t i = 0; i < block_count; ++i) {
        VectorEncoderOutput out;
        auto err = encoder.begin_block(&out, &VectorEncoderOutput::ops());
        if (err != fiber::common::IoErr::None) {
            std::cout << "ERR " << i << ' ' << fiber::common::io_err_name(err) << '\n' << std::flush;
            return true;
        }
        for (const auto &hdr: input_blocks[i]) {
            if (hdr.name == ":scheme") {
                err = encoder.encode_scheme(hdr.value);
            } else if (hdr.name == ":authority") {
                err = encoder.encode_authority(hdr.value);
            } else if (hdr.name == ":path") {
                err = encoder.encode_path(hdr.value);
            } else if (hdr.name == ":protocol") {
                err = encoder.encode_protocol(hdr.value);
            } else {
                const std::uint64_t hash = fiber::http::http_header_name_hash(hdr.name);
                err = encoder.encode_field(hdr.name, hash, hdr.value);
            }
            if (err != fiber::common::IoErr::None) {
                encoder.cancel_block();
                std::cout << "ERR " << i << ' ' << fiber::common::io_err_name(err) << '\n' << std::flush;
                return true;
            }
        }
        err = encoder.finish_block();
        if (err != fiber::common::IoErr::None) {
            std::cout << "ERR " << i << ' ' << fiber::common::io_err_name(err) << '\n' << std::flush;
            return true;
        }
        encoded_hex.push_back(hex_encode(out.buf.data(), out.used));
    }

    std::cout << "OK " << encoded_hex.size() << '\n';
    for (const auto &hex: encoded_hex) {
        std::cout << hex << '\n';
    }
    std::cout << std::flush;
    return true;
}

} // namespace

int main() {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) {
            continue;
        }
        if (line == "QUIT") {
            return 0;
        }
        std::string_view sv(line);
        if (sv.starts_with("DECODE ")) {
            sv.remove_prefix(7);
            const std::size_t sp = sv.find(' ');
            if (sp == std::string_view::npos) {
                std::cout << "ERR 0 BadCommand\n" << std::flush;
                return 2;
            }
            auto max_table = parse_uint<std::uint32_t>(sv.substr(0, sp));
            auto count = parse_uint<std::size_t>(sv.substr(sp + 1));
            if (!max_table || !count) {
                std::cout << "ERR 0 BadCommand\n" << std::flush;
                return 2;
            }
            if (!handle_decode_cmd(*max_table, *count)) {
                return 2;
            }
        } else if (sv.starts_with("ENCODE ")) {
            sv.remove_prefix(7);
            auto count = parse_uint<std::size_t>(sv);
            if (!count) {
                std::cout << "ERR 0 BadCommand\n" << std::flush;
                return 2;
            }
            if (!handle_encode_cmd(*count)) {
                return 2;
            }
        } else {
            std::cout << "ERR 0 UnknownCommand\n" << std::flush;
            return 2;
        }
    }
    return 0;
}
