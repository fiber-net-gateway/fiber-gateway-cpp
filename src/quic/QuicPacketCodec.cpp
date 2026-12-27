#include "quic/QuicPacketCodec.h"

#include <algorithm>
#include <cstring>
#include <expected>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/quic/QuicCursor.h>
#include "quic/QuicCrypto.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

inline constexpr std::uint8_t kLongDcidLenOffset = 5;
inline constexpr std::uint8_t kLongDcidOffset = 6;
inline constexpr std::uint8_t kShortDcidOffset = 1;
inline constexpr std::uint8_t kLongReservedBitsMask = 0x0c;
inline constexpr std::uint8_t kShortReservedBitsMask = 0x18;

[[nodiscard]] bool has_frames(const QuicPacketEncodeSpec &spec) noexcept {
    return spec.payload_len != 0 || (spec.frame_queue != nullptr && !spec.frame_queue->empty()) ||
           spec.frame_count != 0;
}

[[nodiscard]] common::IoResult<std::size_t> encoded_frames_len(const QuicPacketEncodeSpec &spec, bool &ack_eliciting,
                                                               std::size_t &frame_count) noexcept {
    QuicOutputFrame *frames = spec.frames;
    const std::size_t count = spec.frame_count;
    if (frames == nullptr && count != 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::size_t len = 0;
    ack_eliciting = false;
    frame_count = 0;
    if (spec.frame_queue != nullptr) {
        for (QuicOutputFrame *frame = spec.frame_queue->front(); frame != nullptr;
             frame = spec.frame_queue->next_of(*frame)) {
            auto frame_len = quic_output_frame_encoded_len(*frame);
            if (!frame_len) {
                return std::unexpected(frame_len.error());
            }
            len += *frame_len;
            ack_eliciting = ack_eliciting || quic_output_frame_ack_eliciting(frame->type);
            ++frame_count;
        }
    }
    for (std::size_t i = 0; i < count; ++i) {
        auto frame_len = quic_output_frame_encoded_len(frames[i]);
        if (!frame_len) {
            return std::unexpected(frame_len.error());
        }
        len += *frame_len;
        ack_eliciting = ack_eliciting || quic_output_frame_ack_eliciting(frames[i].type);
        ++frame_count;
    }
    return len;
}

[[nodiscard]] common::IoResult<void> encode_frames(QuicWriteCursor &out, const QuicPacketEncodeSpec &spec) noexcept {
    QuicOutputFrame *frames = spec.frames;
    const std::size_t count = spec.frame_count;
    if (frames == nullptr && count != 0) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (spec.frame_queue != nullptr) {
        for (QuicOutputFrame *frame = spec.frame_queue->front(); frame != nullptr;
             frame = spec.frame_queue->next_of(*frame)) {
            auto written = quic_create_output_frame(&out, *frame);
            if (!written) {
                return std::unexpected(written.error());
            }
        }
    }
    for (std::size_t i = 0; i < count; ++i) {
        auto written = quic_create_output_frame(&out, frames[i]);
        if (!written) {
            return std::unexpected(written.error());
        }
    }
    return {};
}

[[nodiscard]] QuicPacketProtectionKeyView keys_for_packet(QuicConnection &connection, QuicEncryptionLevel level,
                                                          bool write_keys) noexcept {
    return connection.packet_keys(level, write_keys);
}

} // namespace

common::IoResult<std::size_t> quic_create_version_negotiation_packet(const QuicPacketHeader &request,
                                                                     std::span<const std::uint32_t> supported_versions,
                                                                     QuicWriteCursor &out) noexcept {
    if (!request.long_header || supported_versions.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t start = out.offset();
    auto wrote = out.write_u8(request.flags);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_be32(0);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_u8(request.dcid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_bytes(request.dcid.data(), request.dcid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_u8(request.scid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_bytes(request.scid.data(), request.scid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    // The advertisement carries the caller's Offered Versions (RFC 9368
    // §2.1); a server MAY append reserved 0x?a?a?a?a grease entries.
    for (const std::uint32_t supported: supported_versions) {
        wrote = out.write_be32(supported);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
    }
    return out.offset() - start;
}

common::IoResult<std::size_t> quic_create_retry_packet(const QuicRetryPacketSpec &spec, QuicWriteCursor &out) noexcept {
    if (spec.token.empty() || spec.token.data == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const QuicVersionSpec *version = quic_version_spec(spec.version);
    if (version == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t start = out.offset();
    auto wrote = out.write_u8(kPacketFlagLong | kPacketFlagFixed | version->retry_type_bits);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_be32(spec.version);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_u8(spec.dcid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_bytes(spec.dcid.data(), spec.dcid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_u8(spec.scid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_bytes(spec.scid.data(), spec.scid.size());
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = out.write_bytes(spec.token.data, spec.token.len);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }

    std::uint8_t tag[kAeadTagLength]{};
    const std::size_t retry_without_tag_len = out.offset() - start;
    auto tagged = quic_create_retry_integrity_tag(*version, spec.original_dcid, out.begin() + start,
                                                  retry_without_tag_len, tag, sizeof(tag));
    if (!tagged) {
        return std::unexpected(tagged.error());
    }
    wrote = out.write_bytes(tag, sizeof(tag));
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    return out.offset() - start;
}

common::IoResult<QuicConnectionId> quic_get_packet_dcid(const std::uint8_t *datagram, std::size_t datagram_len,
                                                        std::uint8_t short_dcid_len) noexcept {
    if (datagram == nullptr || datagram_len == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::size_t len = short_dcid_len;
    std::size_t offset = kShortDcidOffset;
    if (quic_is_long_packet(datagram[0])) {
        if (datagram_len < kLongDcidLenOffset + 1) {
            return std::unexpected(common::IoErr::Invalid);
        }
        len = datagram[kLongDcidLenOffset];
        offset = kLongDcidOffset;
    }
    if (len > kMaxConnectionIdLength || datagram_len < offset + len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return QuicConnectionId::from_bytes(datagram + offset, len);
}

common::IoResult<QuicPacketEncodeResult> quic_encode_packet(QuicConnection &connection,
                                                            const QuicPacketEncodeSpec &spec,
                                                            QuicPacketPlaintext plaintext, std::uint8_t *out,
                                                            std::size_t out_cap) noexcept {
    if (out == nullptr || plaintext.data == nullptr || plaintext.capacity == 0 || !has_frames(spec)) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const bool raw_payload = spec.payload != nullptr || spec.payload_len != 0;
    if (raw_payload && (spec.payload == nullptr || spec.frame_queue != nullptr || spec.frames != nullptr ||
                        spec.frame_count != 0 || spec.payload_frame_count == 0)) {
        return std::unexpected(common::IoErr::Invalid);
    }

    bool ack_eliciting = spec.payload_ack_eliciting;
    std::size_t frame_count = spec.payload_frame_count;
    std::size_t payload_len = spec.payload_len;
    if (!raw_payload) {
        auto measured_payload_len = encoded_frames_len(spec, ack_eliciting, frame_count);
        if (!measured_payload_len) {
            return std::unexpected(measured_payload_len.error());
        }
        payload_len = *measured_payload_len;
    }

    if (spec.level == QuicEncryptionLevel::Application) {
        auto prepared = connection.prepare_application_packet_encryption();
        if (!prepared) {
            return std::unexpected(prepared.error());
        }
    }
    const auto keys = keys_for_packet(connection, spec.level, true);
    if (!keys.ready()) {
        return std::unexpected(common::IoErr::NotFound);
    }

    const std::size_t target_len = spec.max_packet_len == 0 ? out_cap : std::min(spec.max_packet_len, out_cap);
    QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(spec.level);
    if (space_ptr == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto &space = *space_ptr;
    const auto pn_snapshot = quic_preserve_packet_number(space);

    QuicPacketHeader packet{};
    quic_init_packet_header(packet, space, connection.version_spec(), connection.key_phase());
    if (spec.level == QuicEncryptionLevel::EarlyData) {
        packet.level = QuicEncryptionLevel::EarlyData;
        packet.long_header = true;
        packet.type = QuicPacketType::ZeroRtt;
        packet.flags = kPacketFlagLong | kPacketFlagFixed | connection.version_spec().zero_rtt_type_bits |
                       static_cast<std::uint8_t>(packet.pn_len - 1);
        packet.protected_flags = packet.flags;
    }
    packet.version = connection.version();
    packet.dcid = spec.dcid;
    packet.scid = spec.scid;
    packet.token = spec.token;
    packet.packet_number = quic_use_next_packet_number(space);
    packet.truncated_pn = quic_truncate_packet_number(packet.packet_number, packet.pn_len);
    packet.length = packet.pn_len + payload_len + kAeadTagLength;

    const std::size_t min_payload = std::max(quic_packet_payload_capacity(packet, spec.min_packet_len),
                                             static_cast<std::size_t>(4U - packet.pn_len));
    const std::size_t max_payload = quic_packet_payload_capacity(packet, target_len);
    if (min_payload > max_payload || payload_len > max_payload) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(common::IoErr::NoMem);
    }
    const std::size_t padded_payload_len = std::max(payload_len, min_payload);
    packet.length = packet.pn_len + padded_payload_len + kAeadTagLength;

    if (padded_payload_len > plaintext.capacity) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(common::IoErr::NoMem);
    }

    QuicWriteCursor writer(out, out_cap);
    std::uint8_t *pn = nullptr;
    auto header_len = quic_create_packet_header(writer, packet, &pn);
    if (!header_len) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(header_len.error());
    }

    QuicWriteCursor payload_writer(plaintext.data, padded_payload_len);
    if (raw_payload) {
        if (spec.payload != plaintext.data) {
            std::memmove(plaintext.data, spec.payload, payload_len);
        }
    } else {
        auto encoded = encode_frames(payload_writer, spec);
        if (!encoded) {
            quic_restore_packet_number(space, pn_snapshot);
            return std::unexpected(encoded.error());
        }
        payload_len = payload_writer.offset();
    }
    if (payload_len < padded_payload_len) {
        QuicWriteCursor padding_writer(plaintext.data + payload_len, padded_payload_len - payload_len);
        auto padded = padding_writer.fill(0, padded_payload_len - payload_len);
        if (!padded) {
            quic_restore_packet_number(space, pn_snapshot);
            return std::unexpected(padded.error());
        }
    }

    packet.packet_data = out;
    packet.packet_len = *header_len + padded_payload_len + kAeadTagLength;
    packet.protected_pn = pn;
    packet.ciphertext = pn + packet.pn_len;
    packet.ciphertext_len = padded_payload_len + kAeadTagLength;
    if (packet.packet_len > out_cap) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(common::IoErr::NoMem);
    }

    auto sealed = quic_encrypt_packet_payload(packet, keys, plaintext.data, padded_payload_len, out + *header_len,
                                              out_cap - *header_len);
    if (!sealed) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(sealed.error());
    }
    packet.packet_len = *header_len + *sealed;
    if (spec.level == QuicEncryptionLevel::Application) {
        connection.on_application_packet_encrypted(packet.packet_number);
    }

    auto protected_header = quic_apply_header_protection(packet, keys, out, packet.packet_len);
    if (!protected_header) {
        return std::unexpected(protected_header.error());
    }

    QuicPacketEncodeResult result{};
    result.packet_len = packet.packet_len;
    result.packet_number = packet.packet_number;
    result.frame_count = static_cast<std::uint32_t>(frame_count);
    result.ack_eliciting = ack_eliciting;
    return result;
}

common::IoResult<std::size_t> quic_encode_stateless_initial_packet(const QuicVersionSpec &version,
                                                                   QuicPacketProtectionKeyView keys,
                                                                   const QuicPacketEncodeSpec &spec,
                                                                   QuicPacketPlaintext plaintext, std::uint8_t *out,
                                                                   std::size_t out_cap) noexcept {
    if (spec.level != QuicEncryptionLevel::Initial || spec.payload == nullptr || spec.payload_len == 0 ||
        out == nullptr || plaintext.data == nullptr || plaintext.capacity == 0 || !keys.ready()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t target_len = spec.max_packet_len == 0 ? out_cap : std::min(spec.max_packet_len, out_cap);
    QuicPacketHeader packet{};
    packet.level = QuicEncryptionLevel::Initial;
    packet.long_header = true;
    packet.type = QuicPacketType::Initial;
    packet.version = version.version;
    packet.dcid = spec.dcid;
    packet.scid = spec.scid;
    packet.token = spec.token;
    packet.packet_number = 0;
    packet.pn_len = 1;
    packet.truncated_pn = 0;
    packet.flags = kPacketFlagLong | kPacketFlagFixed | version.initial_type_bits;
    packet.protected_flags = packet.flags;
    packet.length = packet.pn_len + spec.payload_len + kAeadTagLength;

    const std::size_t min_payload = std::max(quic_packet_payload_capacity(packet, spec.min_packet_len),
                                             static_cast<std::size_t>(4U - packet.pn_len));
    const std::size_t max_payload = quic_packet_payload_capacity(packet, target_len);
    if (min_payload > max_payload || spec.payload_len > max_payload) {
        return std::unexpected(common::IoErr::NoMem);
    }
    const std::size_t padded_payload_len = std::max(spec.payload_len, min_payload);
    if (padded_payload_len > plaintext.capacity) {
        return std::unexpected(common::IoErr::NoMem);
    }
    packet.length = packet.pn_len + padded_payload_len + kAeadTagLength;

    QuicWriteCursor writer(out, out_cap);
    std::uint8_t *pn = nullptr;
    auto header_len = quic_create_packet_header(writer, packet, &pn);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }

    if (spec.payload != plaintext.data) {
        std::memmove(plaintext.data, spec.payload, spec.payload_len);
    }
    if (spec.payload_len < padded_payload_len) {
        std::memset(plaintext.data + spec.payload_len, 0, padded_payload_len - spec.payload_len);
    }

    packet.packet_data = out;
    packet.packet_len = *header_len + padded_payload_len + kAeadTagLength;
    packet.protected_pn = pn;
    packet.ciphertext = pn + packet.pn_len;
    packet.ciphertext_len = padded_payload_len + kAeadTagLength;
    if (packet.packet_len > out_cap) {
        return std::unexpected(common::IoErr::NoMem);
    }

    auto sealed = quic_encrypt_packet_payload(packet, keys, plaintext.data, padded_payload_len, out + *header_len,
                                              out_cap - *header_len);
    if (!sealed) {
        return std::unexpected(sealed.error());
    }
    packet.packet_len = *header_len + *sealed;

    auto protected_header = quic_apply_header_protection(packet, keys, out, packet.packet_len);
    if (!protected_header) {
        return std::unexpected(protected_header.error());
    }
    return packet.packet_len;
}

common::IoResult<QuicPacketEncodeResult>
quic_seal_prepared_packet(QuicConnection &connection, QuicPacketNumberSpace &space, QuicPacketHeader &packet,
                          std::uint8_t *out, std::size_t out_cap, std::uint8_t *plaintext, std::size_t payload_len,
                          std::size_t min_payload, std::size_t max_payload, std::size_t frame_count,
                          bool ack_eliciting) noexcept {
    if (out == nullptr || plaintext == nullptr || frame_count == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (min_payload > max_payload || payload_len > max_payload) {
        return std::unexpected(common::IoErr::NoMem);
    }

    if (packet.level == QuicEncryptionLevel::Application) {
        auto prepared = connection.prepare_application_packet_encryption();
        if (!prepared) {
            return std::unexpected(prepared.error());
        }
        if (connection.key_phase()) {
            packet.flags |= kPacketFlagKeyPhase;
        } else {
            packet.flags &= static_cast<std::uint8_t>(~kPacketFlagKeyPhase);
        }
        packet.protected_flags = packet.flags;
    }

    const auto keys = keys_for_packet(connection, packet.level, true);
    if (!keys.ready()) {
        return std::unexpected(common::IoErr::NotFound);
    }

    const std::size_t padded_payload_len = std::max(payload_len, min_payload);
    const auto pn_snapshot = quic_preserve_packet_number(space);
    packet.packet_number = quic_use_next_packet_number(space);
    packet.truncated_pn = quic_truncate_packet_number(packet.packet_number, packet.pn_len);
    packet.length = packet.pn_len + padded_payload_len + kAeadTagLength;

    if (payload_len < padded_payload_len) {
        std::memset(plaintext + payload_len, 0, padded_payload_len - payload_len);
    }

    QuicWriteCursor writer(out, out_cap);
    std::uint8_t *pn = nullptr;
    auto header_len = quic_create_packet_header(writer, packet, &pn);
    if (!header_len) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(header_len.error());
    }

    packet.packet_data = out;
    packet.packet_len = *header_len + padded_payload_len + kAeadTagLength;
    packet.protected_pn = pn;
    packet.ciphertext = pn + packet.pn_len;
    packet.ciphertext_len = padded_payload_len + kAeadTagLength;
    if (packet.packet_len > out_cap) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(common::IoErr::NoMem);
    }

    auto sealed = quic_encrypt_packet_payload(packet, keys, plaintext, padded_payload_len, out + *header_len,
                                              out_cap - *header_len);
    if (!sealed) {
        quic_restore_packet_number(space, pn_snapshot);
        return std::unexpected(sealed.error());
    }
    packet.packet_len = *header_len + *sealed;
    if (packet.level == QuicEncryptionLevel::Application) {
        connection.on_application_packet_encrypted(packet.packet_number);
    }

    auto protected_header = quic_apply_header_protection(packet, keys, out, packet.packet_len);
    if (!protected_header) {
        return std::unexpected(protected_header.error());
    }

    QuicPacketEncodeResult result{};
    result.packet_len = packet.packet_len;
    result.packet_number = packet.packet_number;
    result.frame_count = static_cast<std::uint32_t>(frame_count);
    result.ack_eliciting = ack_eliciting;
    return result;
}

common::IoResult<QuicPacketDecodeResult> quic_decode_packet(QuicConnection &connection, std::uint8_t *datagram,
                                                            std::size_t datagram_len,
                                                            std::uint8_t short_dcid_len) noexcept {
    if (datagram == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicPacketDecodeResult result{};
    auto parsed = quic_parse_packet_header(datagram, datagram_len, short_dcid_len, result.header);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }

    auto decoded = quic_decode_packet(connection, datagram, result.header, result.payload, result.read_epoch);
    if (!decoded) {
        return std::unexpected(decoded.error());
    }
    return result;
}

common::IoResult<QuicPacketDecodeResult> quic_decode_packet(QuicConnection &connection, std::uint8_t *datagram,
                                                            QuicPacketHeader packet) noexcept {
    QuicPacketDecodeResult result{};
    result.header = packet;
    auto decoded = quic_decode_packet(connection, datagram, result.header, result.payload, result.read_epoch);
    if (!decoded) {
        return std::unexpected(decoded.error());
    }
    return result;
}

common::IoResult<void> quic_decode_packet(QuicConnection &connection, std::uint8_t *datagram, QuicPacketHeader &packet,
                                          mem::IoBuf &payload_out, QuicReadKeyEpoch &read_epoch_out) noexcept {
    FIBER_ASSERT(datagram != nullptr && packet.packet_data == datagram);

    // Compatible version negotiation: Initial long headers route to the
    // legacy read epoch by their Version field (feature/quic_v2.md §11.2).
    const auto keys = packet.long_header && packet.level == QuicEncryptionLevel::Initial
                              ? connection.select_initial_read_keys(packet.version)
                              : keys_for_packet(connection, packet.level, false);
    if (!keys.ready()) {
        return std::unexpected(common::IoErr::NotFound);
    }

    if (packet.ciphertext_len == 0) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }
    QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(packet.level);
    if (space_ptr == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto &space = *space_ptr;

    // Remove header protection and decode the packet number BEFORE acquiring
    // any plaintext buffer so truncated/invalid packets never allocate and the
    // required plaintext size excludes both pn_len and the 16-byte AEAD tag.
    auto unprotected = quic_remove_header_protection(packet, keys, datagram, packet.packet_len);
    if (!unprotected) {
        return std::unexpected(unprotected.error());
    }
    auto read_pn = quic_read_packet_number(packet, space);
    if (!read_pn) {
        return std::unexpected(read_pn.error());
    }
    if (packet.ciphertext_len <= kAeadTagLength) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    const bool is_short_app = !packet.long_header && packet.level == QuicEncryptionLevel::Application;
    QuicReadKeyEpoch read_epoch = QuicReadKeyEpoch::Current;
    QuicPacketProtectionKeyView aead_keys = keys;
    if (is_short_app) {
        // RFC 9001 §6.3 — inspect key_phase after HP removal to pick the AEAD epoch.
        const bool wire_key_phase = (packet.flags & kPacketFlagKeyPhase) != 0;
        read_epoch = connection.app_crypto().select_read_epoch(wire_key_phase, packet.packet_number);
        if (read_epoch == QuicReadKeyEpoch::Next && !connection.app_crypto().next_read().ready()) {
            // Gate lazy materialization behind handshake_confirmed so unconfirmed
            // connections never allocate/derive next-epoch keys on forged flips.
            // Once materialized, next_read_key_ stays cached for the generation so
            // repeated forged flips cannot amplify HKDF/AEAD setup cost.
            if (!connection.handshake_confirmed() || !connection.app_crypto().next_read_secret_ready()) {
                return std::unexpected(common::IoErr::Invalid);
            }
            auto materialized = quic_ensure_next_read_key(connection.app_crypto(), connection.version_spec());
            if (!materialized) {
                return std::unexpected(materialized.error());
            }
        }
        aead_keys = connection.app_crypto().read(read_epoch);
        if (!aead_keys.ready()) {
            return std::unexpected(common::IoErr::Invalid);
        }
    }

    const std::size_t plaintext_needed = packet.ciphertext_len - kAeadTagLength;
    mem::IoBuf plaintext = connection.acquire_rx_plaintext_buf(plaintext_needed);
    if (!plaintext) [[unlikely]] {
        return std::unexpected(common::IoErr::NoMem);
    }

    auto opened = quic_decrypt_aead_payload(packet, aead_keys, plaintext.writable_data(), plaintext.writable());
    if (!opened) {
        connection.return_rx_plaintext_buf(std::move(plaintext));
        if (is_short_app) {
            const bool below_limit = connection.record_application_authentication_failure();
            return std::unexpected(below_limit ? opened.error() : common::IoErr::Busy);
        }
        return std::unexpected(opened.error());
    }

    if (opened->empty()) {
        connection.return_rx_plaintext_buf(std::move(plaintext));
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::uint8_t reserved_mask = packet.long_header ? kLongReservedBitsMask : kShortReservedBitsMask;
    if ((packet.flags & reserved_mask) != 0) {
        connection.return_rx_plaintext_buf(std::move(plaintext));
        return std::unexpected(common::IoErr::Invalid);
    }

    FIBER_ASSERT(opened->data == plaintext.writable_data());
    plaintext.commit(opened->len);

    // Initial protection does not authenticate the sender. Validate the entire
    // payload before any frame has side effects so a malformed Initial can be
    // discarded without letting an attacker partially advance connection state.
    // Strongly protected packets are parsed once by process_decoded_packet;
    // malformed frames there terminate the authenticated connection.
    if (packet.level == QuicEncryptionLevel::Initial) {
        QuicReadCursor payload_reader(plaintext.readable_data(), plaintext.readable());
        QuicInputFrame frame(QuicInputFrame::NoInit{});
        while (!payload_reader.empty()) {
            auto parsed = quic_parse_frame_for_receiver(connection.role(), packet.level, payload_reader, frame);
            if (!parsed) {
                connection.return_rx_plaintext_buf(std::move(plaintext));
                return std::unexpected(parsed.error());
            }
        }
    }

    space.record_received_packet_number(packet.packet_number);
    payload_out = std::move(plaintext);
    read_epoch_out = read_epoch;
    return {};
}

} // namespace fiber::quic
