#include <fiber/http/Http3Client.h>

namespace fiber::http {

Http3Client::Http3Client(quic::QuicUdpEndpoint &endpoint, Options options) noexcept :
    endpoint_(endpoint), options_(options) {
    if (options_.local_settings.max_field_section_size == 0) {
        options_.local_settings.max_field_section_size = options_.max_header_list_size;
    }
}

} // namespace fiber::http
