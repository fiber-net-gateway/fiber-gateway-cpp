#include <fiber/net/TlsTcpStream.h>

namespace fiber::net {

TlsTcpStream::TlsTcpStream(fiber::event::EventLoop &loop, int fd, SocketAddress remote_addr) :
    stream_(loop, fd), remote_addr_(remote_addr) {}

TlsTcpStream::~TlsTcpStream() = default;

} // namespace fiber::net
