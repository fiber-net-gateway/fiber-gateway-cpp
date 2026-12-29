#include <fiber/http/Http3Client.h>

namespace fiber::http {

Http3Client::Http3Client(quic::QuicUdpEndpoint &endpoint, Options options) noexcept :
    endpoint_(endpoint), options_(options) {
    // Only the QPACK static table is implemented (RFC 9204 section 3.2.3).
    options_.local_settings.qpack_max_table_capacity = 0;
    options_.local_settings.qpack_blocked_streams = 0;
    if (options_.local_settings.max_field_section_size == 0) {
        options_.local_settings.max_field_section_size = options_.max_header_list_size;
    }
}

} // namespace fiber::http
