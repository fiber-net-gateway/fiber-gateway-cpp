#include "TlsSuitePreference.h"

namespace fiber::tls {

const std::array<std::uint16_t, 9> &tls_effective_suite_order() noexcept {
    return tls_has_aes_hardware() ? kTlsSuitePreference : kTlsSuitePreferenceChaChaFirst;
}

} // namespace fiber::tls
