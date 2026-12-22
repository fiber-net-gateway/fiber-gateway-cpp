#include <fiber/http_script/ExchangeConstExtension.h>

#include <fiber/http_script/ScriptExchangeCtx.h>

#include <fiber/script/JsValue.h>

#include <algorithm>
#include <array>
#include <limits>

namespace fiber::http_script {
namespace {

fiber::script::AbiResult native_string(std::string_view value) noexcept {
    if (value.empty()) {
        // Normalize to a non-null data pointer for make_native_string.
        // NOLINTNEXTLINE(bugprone-string-constructor)
        value = std::string_view("", 0);
    }
    return fiber::script::AbiResult::success(fiber::script::JsValue::make_native_string(value.data(), value.size()));
}

fiber::script::AbiResult optional_native_string(std::string_view value) noexcept {
    if (value.empty()) {
        return fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
    }
    return native_string(value);
}

fiber::script::AbiResult uint_constant(std::uint64_t value) noexcept {
    constexpr auto kMax = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    return fiber::script::AbiResult::success(
            fiber::script::JsValue::make_integer(static_cast<std::int64_t>(std::min(value, kMax))));
}

std::string_view http_version_text(fiber::http::HttpVersion version) noexcept {
    switch (version) {
        case fiber::http::HttpVersion::HTTP_0_9:
            return "HTTP/0.9";
        case fiber::http::HttpVersion::HTTP_1_0:
            return "HTTP/1.0";
        case fiber::http::HttpVersion::HTTP_1_1:
            return "HTTP/1.1";
        case fiber::http::HttpVersion::HTTP_2_0:
            return "HTTP/2";
        case fiber::http::HttpVersion::HTTP_3_0:
            return "HTTP/3";
    }
    return {};
}

} // namespace

struct ExchangeConstExtension::Table {
    std::array<FieldRef, static_cast<std::size_t>(Field::Count)> fields{};
    std::array<HostCallable, static_cast<std::size_t>(Field::Count)> callables{};

    Table() noexcept {
        for (std::size_t i = 0; i < fields.size(); ++i) {
            fields[i].field = static_cast<Field>(i);
            callables[i].kind = HostCallable::Kind::SyncConstant;
            callables[i].userdata = &fields[i];
            callables[i].constant = &ExchangeConstExtension::constant_fn;
            if (i < static_cast<std::size_t>(Field::ConnRemoteAddr)) {
                callables[i].debug_name = "$req";
            } else if (i < static_cast<std::size_t>(Field::TlsVersion)) {
                callables[i].debug_name = "$conn";
            } else {
                callables[i].debug_name = "$tls";
            }
        }
    }
};

const ExchangeConstExtension::Table &ExchangeConstExtension::table() noexcept {
    static const Table kTable;
    return kTable;
}

const fiber::script::std_lib::StdLibrary::ExtOps &ExchangeConstExtension::ops() noexcept {
    static const fiber::script::std_lib::StdLibrary::ExtOps kOps{
            .resolve_constant = &ExchangeConstExtension::resolve_constant_op,
    };
    return kOps;
}

const ExchangeConstExtension::HostCallable *
ExchangeConstExtension::resolve_constant_op(void *ctx, std::string_view namespace_name, std::string_view key) noexcept {
    return ctx == nullptr ? nullptr : resolve_constant(namespace_name, key);
}

const ExchangeConstExtension::HostCallable *ExchangeConstExtension::resolve_constant(std::string_view namespace_name,
                                                                                     std::string_view key) noexcept {
    Field field;
    if (namespace_name == "$req") {
        if (key == "uri") {
            field = Field::ReqUri;
        } else if (key == "method") {
            field = Field::ReqMethod;
        } else if (key == "path") {
            field = Field::ReqPath;
        } else if (key == "query") {
            field = Field::ReqQuery;
        } else if (key == "host") {
            field = Field::ReqHost;
        } else {
            return nullptr;
        }
    } else if (namespace_name == "$conn") {
        if (key == "remote_addr") {
            field = Field::ConnRemoteAddr;
        } else if (key == "remote_port") {
            field = Field::ConnRemotePort;
        } else if (key == "local_addr") {
            field = Field::ConnLocalAddr;
        } else if (key == "local_port") {
            field = Field::ConnLocalPort;
        } else if (key == "id") {
            field = Field::ConnId;
        } else if (key == "requests") {
            field = Field::ConnRequests;
        } else if (key == "stream_id") {
            field = Field::ConnStreamId;
        } else if (key == "transport") {
            field = Field::ConnTransport;
        } else if (key == "http_version") {
            field = Field::ConnHttpVersion;
        } else if (key == "scheme") {
            field = Field::ConnScheme;
        } else if (key == "tls") {
            field = Field::ConnTls;
        } else {
            return nullptr;
        }
    } else if (namespace_name == "$tls") {
        if (key == "version") {
            field = Field::TlsVersion;
        } else if (key == "cipher") {
            field = Field::TlsCipher;
        } else if (key == "sni") {
            field = Field::TlsSni;
        } else if (key == "alpn") {
            field = Field::TlsAlpn;
        } else if (key == "session_resumed") {
            field = Field::TlsSessionResumed;
        } else if (key == "early_data") {
            field = Field::TlsEarlyData;
        } else {
            return nullptr;
        }
    } else {
        return nullptr;
    }
    return &table().callables[static_cast<std::size_t>(field)];
}

fiber::script::AbiResult ExchangeConstExtension::constant_fn(void *userdata, const HostCallFrame &frame) noexcept {
    const auto *ref = static_cast<const FieldRef *>(userdata);
    auto *context = static_cast<ScriptExchangeCtx *>(frame.attach);
    if (ref == nullptr || context == nullptr) {
        return fiber::script::AbiResult::abort(fiber::script::ScriptAbortReason::InvalidState);
    }

    switch (ref->field) {
        case Field::ReqUri:
            return native_string(context->exchange_.uri().unparsed_uri);
        case Field::ReqMethod:
            return native_string(context->exchange_.method_view());
        case Field::ReqPath:
            return native_string(context->exchange_.uri().path);
        case Field::ReqQuery:
            return native_string(context->exchange_.uri().query);
        case Field::ReqHost:
            return context->host_constant();
        case Field::ConnRemoteAddr:
            return context->remote_address_constant();
        case Field::ConnRemotePort:
            return fiber::script::AbiResult::success(
                    fiber::script::JsValue::make_integer(context->exchange_.remote_addr().port()));
        case Field::ConnLocalAddr:
            return context->local_address_constant();
        case Field::ConnLocalPort:
            return fiber::script::AbiResult::success(
                    fiber::script::JsValue::make_integer(context->exchange_.local_addr().port()));
        case Field::ConnId:
            return uint_constant(context->exchange_.connection_id());
        case Field::ConnRequests:
            return uint_constant(context->exchange_.connection_requests());
        case Field::ConnStreamId:
            return uint_constant(context->exchange_.stream_id());
        case Field::ConnTransport:
            return optional_native_string(context->exchange_.connection_info().transport_name());
        case Field::ConnHttpVersion:
            return native_string(http_version_text(context->exchange_.version()));
        case Field::ConnScheme:
            return native_string(context->connection_.scheme);
        case Field::ConnTls:
            return fiber::script::AbiResult::success(fiber::script::JsValue::make_boolean(context->connection_.tls));
        case Field::TlsVersion: {
            const fiber::http::HttpTlsInfo *tls = context->exchange_.tls_info();
            return tls != nullptr ? optional_native_string(tls->version_name())
                                  : fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
        }
        case Field::TlsCipher: {
            const fiber::http::HttpTlsInfo *tls = context->exchange_.tls_info();
            return tls != nullptr ? optional_native_string(tls->cipher_name())
                                  : fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
        }
        case Field::TlsSni: {
            const fiber::http::HttpTlsInfo *tls = context->exchange_.tls_info();
            return tls != nullptr ? optional_native_string(tls->sni)
                                  : fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
        }
        case Field::TlsAlpn: {
            const fiber::http::HttpTlsInfo *tls = context->exchange_.tls_info();
            return tls != nullptr ? optional_native_string(tls->alpn)
                                  : fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
        }
        case Field::TlsSessionResumed: {
            const fiber::http::HttpTlsInfo *tls = context->exchange_.tls_info();
            return tls != nullptr ? fiber::script::AbiResult::success(
                                            fiber::script::JsValue::make_boolean(tls->session_resumed))
                                  : fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
        }
        case Field::TlsEarlyData: {
            const fiber::http::HttpTlsInfo *tls = context->exchange_.tls_info();
            return tls != nullptr ? fiber::script::AbiResult::success(
                                            fiber::script::JsValue::make_boolean(tls->early_data_accepted))
                                  : fiber::script::AbiResult::success(fiber::script::JsValue::make_null());
        }
        case Field::Count:
            break;
    }
    return fiber::script::AbiResult::abort(fiber::script::ScriptAbortReason::InvalidState);
}

} // namespace fiber::http_script
