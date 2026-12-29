#include <fiber/quic/QuicConnectionId.h>

#include <type_traits>

namespace fiber::quic {

static_assert(std::is_trivially_copyable_v<QuicConnectionId>);
static_assert(sizeof(QuicConnectionId) == kMaxConnectionIdLength + 1);
static_assert(std::is_standard_layout_v<QuicConnectionIdIndex>);
static_assert(sizeof(QuicConnectionIdIndex) == 48);
static_assert(std::is_standard_layout_v<QuicStatelessResetTokenIndex>);
static_assert(sizeof(QuicStatelessResetTokenIndex) == 32);
static_assert(std::is_standard_layout_v<QuicRemoteConnectionIdSlot>);
static_assert(sizeof(QuicRemoteConnectionIdSlot) == 80);

} // namespace fiber::quic
