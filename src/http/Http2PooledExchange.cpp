#include <fiber/http/Http2PooledExchange.h>

namespace fiber::http {
Http2PooledExchange::Http2PooledExchange(Http2ConnectionPoolCore::Lease lease) noexcept :
    lease_(std::move(lease)), ex_(lease_.open_exchange()) {}
Http2PooledExchange::Http2PooledExchange(Http2PooledExchange &&other) noexcept :
    lease_(std::move(other.lease_)), ex_(std::move(other.ex_)) {}
Http2PooledExchange &Http2PooledExchange::operator=(Http2PooledExchange &&other) noexcept {
    if (this != &other) {
        reset();
        lease_ = std::move(other.lease_);
        ex_ = std::move(other.ex_);
    }
    return *this;
}
Http2PooledExchange::~Http2PooledExchange() { reset(); }
void Http2PooledExchange::reset() noexcept {
    // Abort explicitly before releasing the exchange so a failed RST_STREAM
    // can shut down the connection before returning capacity to the pool.
    // A stream whose outbound batch is still in flight stays attached until
    // that batch drains; Http2LocalStreamGate enforces the wire concurrency
    // limit if a newly acquired lease races to attach before detach completes.
    if (auto *stream = ex_.stream();
        stream && stream->attached_to_connection() && !(stream->local_end_stream() && stream->remote_end_stream())) {
        auto aborted = ex_.abort();
        if (!aborted && lease_.valid())
            lease_.connection().shutdown(aborted.error());
    }
    ex_ = ClientHttp2Exchange{};
    lease_.reset();
}
} // namespace fiber::http
