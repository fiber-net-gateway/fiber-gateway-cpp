#include <fiber/http_script/HttpClientFuncs.h>

#include "http_script/IoBufChainSink.h"

#include <fiber/http_script/ScriptExchangeCtx.h>
#include <fiber/http_script/ScriptRequestBody.h>

#include <fiber/async/Task.h>
#include <fiber/common/Assert.h>
#include <fiber/common/IoError.h>
#include <fiber/common/json/JsonEncode.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/common/util/UrlForm.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/ClientHttp1Exchange.h>
#include <fiber/http/ClientHttp1Types.h>
#include <fiber/http/Http1ClientConnection.h>
#include <fiber/http/HttpBodyPipe.h>
#include <fiber/http/HttpBodySpec.h>
#include <fiber/http/HttpCommon.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpExchangeIo.h>
#include <fiber/http/HttpHeaderHash.h>
#include <fiber/http/HttpHeaders.h>
#include <fiber/http/HttpProxyCore.h>
#include <fiber/http/HttpWebSocketProxy.h>
#include <fiber/script/AsyncTask.h>
#include <fiber/script/JsGc.h>
#include <fiber/script/JsValue.h>
#include <fiber/script/Library.h>
#include <fiber/script/ScriptResult.h>
#include <fiber/script/gc/GcInternal.h>
#include <fiber/script/json/JsValueEncode.h>
#include <fiber/script/std/NodeText.h>
#include <fiber/script/std/StdLibrary.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string_view>
#include <utility>

namespace fiber::http_script {

using fiber::script::AbiResult;
using fiber::script::AsyncTask;
using fiber::script::ConstValueHandle;
using fiber::script::GcHeap;
using fiber::script::JsNodeType;
using fiber::script::JsValue;
using fiber::script::Library;
using fiber::script::ScriptAbortReason;
using fiber::script::ValueHandle;
using fiber::script::std_lib::binary_bytes;
using fiber::script::std_lib::node_json_to_string;
using fiber::script::std_lib::string_utf8_view;
using namespace fiber::http::proxy_core;

namespace {

constexpr std::chrono::milliseconds kDefaultTimeout{30000};
// How long a client may leave a proxied response body write waiting. Fixed rather than taken from
// the script's timeout, which describes the upstream.
constexpr std::chrono::milliseconds kResponseBodyWriteTimeout{30000};

// Budgets against a hostile upstream: the buffered response body is capped
// (options.maxResponseSize overrides the default) and only a bounded run of
// informational responses is tolerated before a final status must arrive.
constexpr std::size_t kDefaultMaxResponseBytes = static_cast<std::size_t>(8) * 1024 * 1024;
constexpr int kMaxInformationalResponses = 16;
// Tighter than the pipe's default: a body held for a GC copy can reach
// maxResponseSize, so what it pins must stay close to what it counts.
constexpr std::size_t kHeldBodyCoalesceRatio = 2;

constexpr std::string_view kRequestUrlHostError =
        "http.request: 'url' is the request path?query (e.g. \"/items?q=1\"), not a host; "
        "bind the upstream host with: directive svc = http \"<host>\";";
constexpr std::string_view kProxyPassUrlHostError =
        "http.proxyPass: 'url' is the request path?query (e.g. \"/items?q=1\"), not a host; "
        "bind the upstream host with: directive svc = http \"<host>\";";

// Pre-hashed header names for per-response lookups.
constexpr std::uint64_t kContentTypeHash = fiber::http::http_header_name_hash("content-type");
constexpr std::uint64_t kContentLengthHash = fiber::http::http_header_name_hash("content-length");

bool icase_starts_with(std::string_view text, std::string_view prefix) noexcept {
    if (text.size() < prefix.size()) {
        return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[i])) != prefix[i]) {
            return false;
        }
    }
    return true;
}

ScriptExchangeCtx *ctx_of(const Library::HostCallFrame &frame) noexcept {
    return static_cast<ScriptExchangeCtx *>(frame.attach);
}

AbiResult error_exn(GcHeap &heap, std::string_view message) noexcept {
    static constexpr char kErrorName[] = "Error";
    GcHeap::LocalMark mark(heap);
    ValueHandle ex = heap.local_value();
    if (!ex) {
        return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }
    if (!fiber::script::gc_make_exception(&heap, ex, -1, kErrorName, sizeof(kErrorName) - 1, message.data(),
                                          message.size())) {
        return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }
    return AbiResult::exception(*ex);
}

AsyncTask invalid_state_async() noexcept { co_return AbiResult::abort(ScriptAbortReason::InvalidState); }

JsValue get_field(GcHeap &heap, JsValue object, const char *key, std::size_t key_len) noexcept {
    if (js_value_type(object) != JsNodeType::Object) {
        return JsValue::make_undefined();
    }
    JsValue out = JsValue::make_undefined();
    fiber::script::gc_object_get_key(&heap, ConstValueHandle(&object), key, key_len, ValueHandle(&out));
    return out;
}

std::string_view field_string(GcHeap &heap, const JsValue &object, const char *key, std::size_t key_len) noexcept {
    JsValue v = get_field(heap, object, key, key_len);
    std::string_view sv;
    return string_utf8_view(v, sv) ? sv : std::string_view{};
}

int field_int(GcHeap &heap, const JsValue &object, const char *key, std::size_t key_len, int def) noexcept {
    JsValue v = get_field(heap, object, key, key_len);
    return js_value_type(v) == JsNodeType::Integer ? static_cast<int>(fiber::script::js_value_int64(v)) : def;
}

bool field_bool(GcHeap &heap, const JsValue &object, const char *key, std::size_t key_len, bool def) noexcept {
    JsValue v = get_field(heap, object, key, key_len);
    return js_value_type(v) == JsNodeType::Boolean ? fiber::script::js_value_bool(v) : def;
}

std::chrono::milliseconds resolve_timeout(GcHeap &heap, const JsValue &options) noexcept {
    JsValue v = get_field(heap, options, "timeout", 7);
    if (js_value_type(v) == JsNodeType::Integer) {
        const auto ms = fiber::script::js_value_int64(v);
        if (ms > 0) {
            return std::chrono::milliseconds(ms);
        }
    }
    return kDefaultTimeout;
}

std::size_t resolve_max_response_bytes(GcHeap &heap, const JsValue &options) noexcept {
    JsValue v = get_field(heap, options, "maxResponseSize", 15);
    if (js_value_type(v) == JsNodeType::Integer) {
        const auto bytes = fiber::script::js_value_int64(v);
        if (bytes > 0) {
            return static_cast<std::size_t>(bytes);
        }
    }
    return kDefaultMaxResponseBytes;
}

fiber::http::HttpMethod resolve_http_method(std::string_view name, fiber::http::HttpMethod def) noexcept {
    auto eq = [](std::string_view a, const char *b) noexcept {
        const std::size_t n = std::strlen(b);
        if (a.size() != n) {
            return false;
        }
        for (std::size_t i = 0; i < n; ++i) {
            char c = a[i];
            if (c >= 'a' && c <= 'z') {
                c = static_cast<char>(c - 'a' + 'A');
            }
            if (c != b[i]) {
                return false;
            }
        }
        return true;
    };
    if (eq(name, "GET"))
        return fiber::http::HttpMethod::Get;
    if (eq(name, "POST"))
        return fiber::http::HttpMethod::Post;
    if (eq(name, "PUT"))
        return fiber::http::HttpMethod::Put;
    if (eq(name, "DELETE"))
        return fiber::http::HttpMethod::Delete;
    if (eq(name, "HEAD"))
        return fiber::http::HttpMethod::Head;
    if (eq(name, "OPTIONS"))
        return fiber::http::HttpMethod::Options;
    if (eq(name, "PATCH"))
        return fiber::http::HttpMethod::Patch;
    return def;
}

[[nodiscard]] bool checked_add(std::size_t &acc, std::size_t delta) noexcept {
    if (delta > std::numeric_limits<std::size_t>::max() - acc) {
        return false;
    }
    acc += delta;
    return true;
}

// Exact encoded byte length of "k=v&..." for an Object's fields (arrays expand to repeated
// keys), mirroring Java's UrlEncoded.encodeInto query/form construction. Returns false on
// size_t overflow.
[[nodiscard]] bool object_pairs_form_size(const JsValue &obj, std::size_t &out_len) noexcept {
    out_len = 0;
    if (js_value_type(obj) != JsNodeType::Object) {
        return true;
    }
    const fiber::script::GcObject *o = fiber::script::js_value_heap_ptr<fiber::script::GcObject>(obj);
    fiber::script::std_lib::NodeTextScratch value_scratch;
    bool first = true;
    auto add_pair = [&](std::size_t key_enc_len, std::string_view value) noexcept -> bool {
        if (!first && !checked_add(out_len, 1)) {
            return false;
        }
        first = false;
        if (!checked_add(out_len, key_enc_len)) {
            return false;
        }
        if (!checked_add(out_len, 1)) {
            return false;
        }
        return checked_add(out_len, fiber::util::form_encoded_size(value));
    };
    for (const fiber::script::GcObjectEntry *e = fiber::script::gc_object_first_entry(o); e != nullptr;
         e = fiber::script::gc_object_next_entry(o, e)) {
        if (!e->occupied || !e->key) {
            continue;
        }
        std::string_view key;
        (void) fiber::script::gc_string_utf8_view(e->key, key);
        const std::size_t key_enc_len = fiber::util::form_encoded_size(key);
        const JsValue &v = e->value;
        if (js_value_type(v) == JsNodeType::Array) {
            const fiber::script::GcArray *a = fiber::script::js_value_heap_ptr<fiber::script::GcArray>(v);
            for (std::size_t i = 0; i < a->size; ++i) {
                if (!add_pair(key_enc_len, fiber::script::std_lib::node_json_to_string(a->elems[i], value_scratch))) {
                    return false;
                }
            }
        } else {
            if (!add_pair(key_enc_len, fiber::script::std_lib::node_json_to_string(v, value_scratch))) {
                return false;
            }
        }
    }
    return true;
}

// Writes "k=v&..." into dst, which must hold object_pairs_form_size(obj) bytes.
std::size_t object_pairs_encode_into(const JsValue &obj, char *dst) noexcept {
    if (js_value_type(obj) != JsNodeType::Object) {
        return 0;
    }
    const fiber::script::GcObject *o = fiber::script::js_value_heap_ptr<fiber::script::GcObject>(obj);
    fiber::script::std_lib::NodeTextScratch value_scratch;
    std::size_t pos = 0;
    bool first = true;
    auto write_pair = [&](std::string_view key, std::string_view value) noexcept {
        if (!first) {
            dst[pos++] = '&';
        }
        first = false;
        pos += fiber::util::form_encode_into(key, dst + pos);
        dst[pos++] = '=';
        pos += fiber::util::form_encode_into(value, dst + pos);
    };
    for (const fiber::script::GcObjectEntry *e = fiber::script::gc_object_first_entry(o); e != nullptr;
         e = fiber::script::gc_object_next_entry(o, e)) {
        if (!e->occupied || !e->key) {
            continue;
        }
        std::string_view key;
        (void) fiber::script::gc_string_utf8_view(e->key, key);
        const JsValue &v = e->value;
        if (js_value_type(v) == JsNodeType::Array) {
            const fiber::script::GcArray *a = fiber::script::js_value_heap_ptr<fiber::script::GcArray>(v);
            for (std::size_t i = 0; i < a->size; ++i) {
                write_pair(key, fiber::script::std_lib::node_json_to_string(a->elems[i], value_scratch));
            }
        } else {
            write_pair(key, fiber::script::std_lib::node_json_to_string(v, value_scratch));
        }
    }
    return pos;
}

// Contiguous request-target (path[?query]) for Http1RequestHead::target. When no concatenation
// is needed, view borrows directly from options or the inbound URI and storage stays empty;
// otherwise storage holds one exact-sized IoBuf.
struct RequestTarget {
    fiber::mem::IoBuf storage;
    std::string_view view;
};

[[nodiscard]] bool concat_path_query(std::string_view path, std::string_view query, RequestTarget &out) noexcept {
    std::size_t total = path.size();
    if (!checked_add(total, 1) || !checked_add(total, query.size())) {
        return false;
    }
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(total);
    if (!buf) {
        return false;
    }
    char *dst = reinterpret_cast<char *>(buf.writable_data());
    if (!path.empty()) {
        std::memcpy(dst, path.data(), path.size());
    }
    dst[path.size()] = '?';
    std::memcpy(dst + path.size() + 1, query.data(), query.size());
    buf.commit(total);
    out.view = {reinterpret_cast<const char *>(buf.readable_data()), buf.readable()};
    out.storage = std::move(buf);
    return true;
}

// Builds the request-target (path[?query]). `url` (if present) is the full path?query and
// takes precedence; otherwise `path` (defaulting to default_path) + `query` (string or Object,
// or default_query when options.query is neither a non-empty string nor an Object) are used.
// Returns false on allocation failure.
[[nodiscard]] bool build_request_target(GcHeap &heap, const JsValue &options, std::string_view default_path,
                                        std::string_view default_query, RequestTarget &out) noexcept {
    out.storage = {};
    const std::string_view url_sv = field_string(heap, options, "url", 3);
    if (!url_sv.empty()) {
        out.view = url_sv;
        return true;
    }
    std::string_view path = field_string(heap, options, "path", 4);
    if (path.empty()) {
        path = default_path;
    }
    const JsValue qv = get_field(heap, options, "query", 5);
    std::string_view qsv;
    if (string_utf8_view(qv, qsv) && !qsv.empty()) {
        return concat_path_query(path, qsv, out);
    }
    if (js_value_type(qv) == JsNodeType::Object) {
        std::size_t qs_len = 0;
        if (!object_pairs_form_size(qv, qs_len)) {
            return false;
        }
        if (qs_len == 0) {
            out.view = path;
            return true;
        }
        std::size_t total = path.size();
        if (!checked_add(total, 1) || !checked_add(total, qs_len)) {
            return false;
        }
        fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(total);
        if (!buf) {
            return false;
        }
        char *dst = reinterpret_cast<char *>(buf.writable_data());
        if (!path.empty()) {
            std::memcpy(dst, path.data(), path.size());
        }
        dst[path.size()] = '?';
        const std::size_t written = object_pairs_encode_into(qv, dst + path.size() + 1);
        FIBER_ASSERT(written == qs_len);
        buf.commit(total);
        out.view = {reinterpret_cast<const char *>(buf.readable_data()), buf.readable()};
        out.storage = std::move(buf);
        return true;
    }
    if (!default_query.empty()) {
        return concat_path_query(path, default_query, out);
    }
    out.view = path;
    return true;
}

// Applies options.headers (Object: name -> string|null; null removes) onto the request headers.
void apply_options_headers(GcHeap &heap, const JsValue &options, fiber::http::HttpHeaders &headers) noexcept {
    JsValue hv = get_field(heap, options, "headers", 7);
    if (js_value_type(hv) != JsNodeType::Object) {
        return;
    }
    const fiber::script::GcObject *o = fiber::script::js_value_heap_ptr<fiber::script::GcObject>(hv);
    fiber::script::std_lib::NodeTextScratch value_scratch;
    for (const fiber::script::GcObjectEntry *e = fiber::script::gc_object_first_entry(o); e != nullptr;
         e = fiber::script::gc_object_next_entry(o, e)) {
        if (!e->occupied || !e->key) {
            continue;
        }
        std::string_view key;
        (void) fiber::script::gc_string_utf8_view(e->key, key);
        const JsValue &v = e->value;
        if (js_value_type(v) == JsNodeType::Null || js_value_type(v) == JsNodeType::Undefined) {
            headers.remove(key);
            continue;
        }
        std::string_view value = fiber::script::std_lib::node_json_to_string(v, value_scratch);
        if (value.empty()) {
            continue;
        }
        headers.set(key, value);
    }
}

// Applies options.responseHeaders (Object: name -> string|null; null removes) onto a
// downstream response header block.
void apply_options_response_headers(GcHeap &heap, const JsValue &options, fiber::http::HttpHeaders &headers) noexcept {
    JsValue rhv = get_field(heap, options, "responseHeaders", 15);
    if (js_value_type(rhv) != JsNodeType::Object) {
        return;
    }
    const fiber::script::GcObject *object = fiber::script::js_value_heap_ptr<fiber::script::GcObject>(rhv);
    fiber::script::std_lib::NodeTextScratch value_scratch;
    for (const fiber::script::GcObjectEntry *entry = fiber::script::gc_object_first_entry(object); entry != nullptr;
         entry = fiber::script::gc_object_next_entry(object, entry)) {
        if (!entry->occupied || !entry->key) {
            continue;
        }
        std::string_view key;
        (void) fiber::script::gc_string_utf8_view(entry->key, key);
        const JsValue &item = entry->value;
        if (js_value_type(item) == JsNodeType::Null || js_value_type(item) == JsNodeType::Undefined) {
            headers.remove(key);
            continue;
        }
        std::string_view value = fiber::script::std_lib::node_json_to_string(item, value_scratch);
        if (!value.empty()) {
            headers.set(key, value);
        }
    }
}

enum class JsonBodyStatus : std::uint8_t { Encoded, Invalid, OutOfMemory };

// Serializes a JsValue body directly into an IoBufChain (zero staging copy).
JsonBodyStatus json_encode_value(const JsValue &body, fiber::mem::IoBufChain &out) noexcept {
    IoBufChainSink sink(out);
    fiber::json::Generator gen(sink);
    const fiber::json::Generator::Result result = fiber::script::json::encode_js_value(gen, body);
    sink.commit();
    if (result == fiber::json::Generator::Result::OK || result == fiber::json::Generator::Result::GenerateComplete) {
        return JsonBodyStatus::Encoded;
    }
    out.clear();
    return sink.oom() ? JsonBodyStatus::OutOfMemory : JsonBodyStatus::Invalid;
}

// Prepared request body for http.request: Binary/String bodies borrow directly from the
// rooted options JsValue; form/JSON bodies own an IoBufChain.
struct PreparedRequestBody {
    const std::uint8_t *borrowed_data = nullptr;
    std::size_t borrowed_len = 0;
    fiber::mem::IoBufChain owned_chain;
};

// Resolves options.body to borrowed bytes or an IoBufChain + sets content-type when unset.
// Returns the body framing; end_stream=true when there is no body (send_header can close the
// request). nullopt means the encoded body could not be allocated: the request must not go out
// without it.
std::optional<fiber::http::HttpBodySpec> build_request_body(GcHeap &heap, const JsValue &options,
                                                            fiber::http::HttpHeaders &headers, PreparedRequestBody &out,
                                                            bool &end_stream) noexcept {
    JsValue body = get_field(heap, options, "body", 4);
    end_stream = true;
    const JsNodeType bt = js_value_type(body);
    if (bt == JsNodeType::Undefined || bt == JsNodeType::Null) {
        return fiber::http::HttpBodySpec::None();
    }
    const bool has_ct = !headers.get("content-type", kContentTypeHash).empty();

    if (bt == JsNodeType::Binary) {
        const std::uint8_t *d = nullptr;
        std::size_t n = 0;
        if (!binary_bytes(body, d, n) || n == 0) {
            return fiber::http::HttpBodySpec::None();
        }
        if (!has_ct) {
            headers.set("Content-Type", "application/octet-stream");
        }
        out.borrowed_data = d;
        out.borrowed_len = n;
        end_stream = false;
        return fiber::http::HttpBodySpec::ContentLength(n);
    }
    if (bt == JsNodeType::String) {
        std::string_view sv;
        if (!string_utf8_view(body, sv) || sv.empty()) {
            return fiber::http::HttpBodySpec::None();
        }
        if (!has_ct) {
            headers.set("Content-Type", "text/plain;charset=utf-8");
        }
        out.borrowed_data = reinterpret_cast<const std::uint8_t *>(sv.data());
        out.borrowed_len = sv.size();
        end_stream = false;
        return fiber::http::HttpBodySpec::ContentLength(sv.size());
    }
    if (bt == JsNodeType::Object) {
        const std::string_view ct = headers.get("content-type", kContentTypeHash);
        if (ct.contains("application/x-www-form-urlencoded")) {
            std::size_t form_len = 0;
            if (!object_pairs_form_size(body, form_len)) {
                return std::nullopt;
            }
            if (!has_ct) {
                headers.set("Content-Type", "application/x-www-form-urlencoded");
            }
            if (form_len == 0) {
                return fiber::http::HttpBodySpec::None();
            }
            fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(form_len);
            if (!buf) {
                return std::nullopt;
            }
            const std::size_t written = object_pairs_encode_into(body, reinterpret_cast<char *>(buf.writable_data()));
            FIBER_ASSERT(written == form_len);
            buf.commit(form_len);
            if (!out.owned_chain.append(std::move(buf))) {
                return std::nullopt;
            }
            end_stream = false;
            return fiber::http::HttpBodySpec::ContentLength(form_len);
        }
        const JsonBodyStatus status = json_encode_value(body, out.owned_chain);
        if (status == JsonBodyStatus::OutOfMemory) {
            return std::nullopt;
        }
        if (status == JsonBodyStatus::Invalid) {
            return fiber::http::HttpBodySpec::None();
        }
        if (!has_ct) {
            headers.set("Content-Type", "application/json;charset=utf-8");
        }
    } else {
        // number / boolean / array -> JSON
        const JsonBodyStatus status = json_encode_value(body, out.owned_chain);
        if (status == JsonBodyStatus::OutOfMemory) {
            return std::nullopt;
        }
        if (status == JsonBodyStatus::Invalid) {
            return fiber::http::HttpBodySpec::None();
        }
        if (!has_ct) {
            headers.set("Content-Type", "application/json;charset=utf-8");
        }
    }

    end_stream = false;
    return fiber::http::HttpBodySpec::ContentLength(out.owned_chain.readable_bytes());
}

// The upstream host target is bound once at compile time via `directive <name> = http "<target>";`
// and reaches the call as userdata (the HttpDirectiveDef). There is no runtime target resolution
// from the options object -- the host never comes from options.
std::optional<HttpTargetSpec> resolve_target(void *userdata) noexcept {
    if (userdata == nullptr) {
        return std::nullopt;
    }
    return static_cast<const HttpDirectiveDef *>(userdata)->target();
}

// options.url is the request path?query (e.g. "/items?q=1"), never a host. Reject the common
// mistake of putting a full http(s)://host URL there -- the host must come from the directive
// binding.
bool has_host_form_url(GcHeap &heap, const JsValue &options) noexcept {
    const std::string_view sv = field_string(heap, options, "url", 3);
    if (sv.empty()) {
        return false;
    }
    return icase_starts_with(sv, "http://") || icase_starts_with(sv, "https://");
}

// Acquires a connected upstream connection via the app's services. The returned holder owns the
// pool lease (or transient connection) for the call's lifetime; services.acquire performs the
// pool lookup + (DNS-on-miss) connect internally.
struct AcquiredConnection {
    std::unique_ptr<HttpUpstreamConnection> holder;
    fiber::http::Http1ClientConnection *conn = nullptr;
};

fiber::async::Task<fiber::common::IoResult<AcquiredConnection>>
acquire_and_connect(HttpScriptServices &services, const HttpTargetSpec &target,
                    std::chrono::milliseconds timeout) noexcept {
    AcquiredConnection out;
    auto acquire_result = co_await services.acquire(target, timeout);
    if (!acquire_result) {
        co_return std::unexpected(acquire_result.error());
    }
    out.holder = std::move(*acquire_result);
    out.conn = &out.holder->connection();
    co_return out;
}

// ---- GC object field setters (root the value across the set_key allocation) ----

bool gc_put_value(GcHeap &heap, ValueHandle obj_root, const char *key, std::size_t key_len, JsValue value) noexcept {
    GcHeap::LocalMark mark(heap);
    ValueHandle item = heap.local_value();
    if (!item) {
        return false;
    }
    *item = value;
    return fiber::script::gc_object_set_key(&heap, obj_root, key, key_len, *item);
}

bool gc_put_string(GcHeap &heap, ValueHandle obj_root, const char *key, std::size_t key_len,
                   std::string_view value) noexcept {
    GcHeap::LocalMark mark(heap);
    ValueHandle item = heap.local_value();
    if (!item) {
        return false;
    }
    *item = JsValue::make_string(heap, value.data(), value.size());
    if (js_value_type(*item) != JsNodeType::String) {
        return false;
    }
    return fiber::script::gc_object_set_key(&heap, obj_root, key, key_len, *item);
}

bool gc_put_binary_chain(GcHeap &heap, ValueHandle obj_root, const char *key, std::size_t key_len,
                         fiber::mem::IoBufChain &chain) noexcept {
    GcHeap::LocalMark mark(heap);
    ValueHandle item = heap.local_value();
    if (!item) {
        return false;
    }
    const std::size_t len = chain.readable_bytes();
    if (len == 0) {
        *item = JsValue::make_binary(heap, nullptr, 0);
        if (js_value_type(*item) != JsNodeType::Binary) {
            return false;
        }
    } else {
        const std::size_t footprint = fiber::script::gc_detail::saturating_add(len, sizeof(fiber::script::GcBinary));
        if (!heap.ensure_can_alloc(footprint)) {
            return false;
        }
        fiber::script::GcBinary *bin = nullptr;
        {
            GcHeap::NoGcScope no_gc(heap);
            bin = fiber::script::gc_new_binary_uninit(&heap, len);
            if (bin == nullptr) {
                return false;
            }
            drain_chain_into(chain, bin->data);
            *item = fiber::script::js_make_heap_ref(&bin->hdr, fiber::script::GcHeapKind::Binary);
        }
    }
    return fiber::script::gc_object_set_key(&heap, obj_root, key, key_len, *item);
}

// Reads the full upstream response body into a coalesced IoBufChain, bounded by
// max_bytes: an upstream promising an endless body must not balloon host memory.
fiber::async::Task<fiber::common::IoResult<void>> read_full_response_body(fiber::http::ClientHttp1Exchange &exchange,
                                                                          fiber::mem::IoBufChain &out,
                                                                          std::chrono::milliseconds timeout,
                                                                          std::size_t max_bytes) noexcept {
    for (;;) {
        auto read_result = co_await exchange.read_body(kBodyChunkSize, timeout);
        if (!read_result) {
            co_return std::unexpected(read_result.error());
        }
        fiber::mem::IoBufChain &chain = *read_result;
        const bool complete = chain.complete();
        // out.readable_bytes() <= max_bytes holds before every append, so the
        // subtraction cannot underflow.
        if (chain.readable_bytes() > max_bytes - out.readable_bytes()) {
            co_return std::unexpected(fiber::common::IoErr::MessageTooLarge);
        }
        if (!fiber::http::append_coalescing(out, std::move(chain), fiber::http::kBodyCoalesceCapacity,
                                            kHeldBodyCoalesceRatio)) {
            co_return std::unexpected(fiber::common::IoErr::Invalid);
        }
        if (complete) {
            break;
        }
    }
    co_return fiber::common::IoResult<void>{};
}

} // namespace

// ---- http.request(options) -> {status, headers?, body} ----

AsyncTask http_request_fn(void *userdata, const Library::HostCallFrame &frame, Library::Arguments args) noexcept {
    auto *ctx = ctx_of(frame);
    GcHeap *heap = &frame.runtime;
    if (ctx == nullptr || heap == nullptr || ctx->services() == nullptr) {
        co_return AbiResult::abort(ScriptAbortReason::InvalidState);
    }
    HttpScriptServices &services = *ctx->services();
    const JsValue options = (args.args != nullptr && args.argc > 0) ? args.args[0] : JsValue::make_undefined();

    auto target_opt = resolve_target(userdata);
    if (!target_opt) {
        co_return error_exn(*heap, "http.request: missing directive-bound target");
    }
    if (has_host_form_url(*heap, options)) {
        co_return error_exn(*heap, kRequestUrlHostError);
    }
    const std::chrono::milliseconds timeout = resolve_timeout(*heap, options);

    auto acq = co_await acquire_and_connect(services, *target_opt, timeout);
    if (!acq) {
        co_return error_exn(*heap, "http.request: acquire upstream connection failed");
    }
    AcquiredConnection &ac = *acq;

    fiber::http::ClientHttp1Exchange upstream(*ac.conn, ctx->exchange().pool());
    fiber::http::HttpHeaders req_headers(ctx->exchange().pool());
    apply_options_headers(*heap, options, req_headers);
    // HTTP/1.1 requires Host; an ad-hoc request has no inbound header to copy it from, so default
    // to the target's authority unless options.headers supplied one.
    {
        static constexpr std::uint64_t kHostHash = fiber::http::http_header_name_hash("host");
        if (!req_headers.contains("host", kHostHash)) {
            req_headers.set_view("Host", ac.holder->host_header(), "host", kHostHash);
        }
    }

    PreparedRequestBody request_body;
    bool end_stream = true;
    const std::optional<fiber::http::HttpBodySpec> body_spec =
            build_request_body(*heap, options, req_headers, request_body, end_stream);
    if (!body_spec) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }

    const std::string_view method_sv = field_string(*heap, options, "method", 6);
    const fiber::http::HttpMethod method = method_sv.empty()
                                                   ? fiber::http::HttpMethod::Get
                                                   : resolve_http_method(method_sv, fiber::http::HttpMethod::Get);

    RequestTarget target;
    if (!build_request_target(*heap, options, "/", {}, target)) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }

    fiber::http::Http1RequestHead head;
    head.method = method;
    head.target = target.view;
    head.headers = &req_headers;
    head.body = *body_spec;

    auto send_result = co_await upstream.send_header(head, end_stream, timeout);
    target.storage = {};
    if (!send_result) {
        co_return error_exn(*heap, "http.request: send header failed");
    }
    if (!end_stream) {
        fiber::common::IoResult<std::size_t> write_result = 0;
        if (request_body.borrowed_len != 0) {
            write_result =
                    co_await upstream.write_all(request_body.borrowed_data, request_body.borrowed_len, true, timeout);
        } else {
            request_body.owned_chain.mark_complete();
            write_result = co_await upstream.write_all(std::move(request_body.owned_chain), timeout);
        }
        if (!write_result) {
            co_return error_exn(*heap, "http.request: write body failed");
        }
    }

    const fiber::http::Http1ResponseHead *resp_head = nullptr;
    for (int informational = 0;;) {
        auto read_result = co_await upstream.read_header(timeout);
        if (!read_result) {
            co_return error_exn(*heap, "http.request: read header failed");
        }
        if (!(*read_result)->is_informational()) {
            resp_head = *read_result;
            break;
        }
        // An upstream can keep the exchange alive by dripping a 1xx inside
        // every timeout window; only a bounded run of them is legal.
        if (++informational >= kMaxInformationalResponses) {
            co_return error_exn(*heap, "http.request: too many informational responses");
        }
    }

    const bool include_headers = field_bool(*heap, options, "includeHeaders", 14, false);
    const std::size_t max_response_bytes = resolve_max_response_bytes(*heap, options);

    fiber::mem::IoBufChain body_out;
    auto body_read = co_await read_full_response_body(upstream, body_out, timeout, max_response_bytes);
    if (!body_read) {
        if (body_read.error() == fiber::common::IoErr::MessageTooLarge) {
            co_return error_exn(*heap, "http.request: response body exceeds maxResponseSize");
        }
        co_return error_exn(*heap, "http.request: read body failed");
    }

    // Build {status:int, headers?:object, body:binary}.
    GcHeap::LocalMark mark(*heap);
    ValueHandle obj_root = heap->local_value();
    if (!obj_root) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }
    *obj_root = JsValue::make_object(*heap, 4);
    if (js_value_type(*obj_root) != JsNodeType::Object) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }

    if (!gc_put_value(*heap, obj_root, "status", 6, JsValue::make_integer(resp_head->status_code))) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }

    if (include_headers) {
        GcHeap::LocalMark m2(*heap);
        ValueHandle hs = heap->local_value();
        if (!hs) {
            co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
        }
        *hs = JsValue::make_object(*heap, 8);
        if (js_value_type(*hs) != JsNodeType::Object) {
            co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
        }
        for (const fiber::http::HttpHeaders::HeaderField &field: resp_head->headers) {
            if (field.name_len == 0) {
                continue;
            }
            gc_put_string(*heap, hs, field.name_view().data(), field.name_view().size(), field.value_view());
        }
        if (!gc_put_value(*heap, obj_root, "headers", 7, *hs)) {
            co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
        }
    }

    if (!gc_put_binary_chain(*heap, obj_root, "body", 4, body_out)) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }

    co_return AbiResult::success(*obj_root);
}

// ---- http.proxyPass(options) -> upstream status int ----

AsyncTask http_proxy_pass_fn(void *userdata, const Library::HostCallFrame &frame, Library::Arguments args) noexcept {
    auto *ctx = ctx_of(frame);
    GcHeap *heap = &frame.runtime;
    if (ctx == nullptr || heap == nullptr || ctx->services() == nullptr) {
        co_return AbiResult::abort(ScriptAbortReason::InvalidState);
    }
    HttpScriptServices &services = *ctx->services();
    fiber::http::HttpExchange &exchange = ctx->exchange();
    const JsValue options = (args.args != nullptr && args.argc > 0) ? args.args[0] : JsValue::make_undefined();

    const bool websocket_requested = field_bool(*heap, options, "websocket", 9, false);
    WebSocketHandshake websocket;
    if (websocket_requested) {
        websocket.downstream = detect_websocket_downstream(exchange);
        if (!websocket.active()) {
            co_return error_exn(*heap, "http.proxyPass: websocket=true requires a WebSocket downstream request");
        }
        if (!prepare_websocket_handshake(websocket)) {
            co_return error_exn(*heap, "http.proxyPass: prepare websocket handshake failed");
        }
    } else if (exchange.request_body_spec().is_raw()) {
        co_return error_exn(*heap, "http.proxyPass: CONNECT tunnels are only proxied with websocket=true");
    }

    auto target_opt = resolve_target(userdata);
    if (!target_opt) {
        co_return error_exn(*heap, "http.proxyPass: missing directive-bound target");
    }
    if (has_host_form_url(*heap, options)) {
        co_return error_exn(*heap, kProxyPassUrlHostError);
    }
    const std::chrono::milliseconds timeout = resolve_timeout(*heap, options);

    fiber::http::HttpHeaders req_headers(exchange.pool());
    // Copy inbound request headers (hop-by-hop filtered), then apply options.headers overrides.
    for (const fiber::http::HttpHeaders::HeaderField &field: exchange.request_headers()) {
        if (field.name_len == 0 || should_skip_proxy_request_header(exchange.request_headers(), field)) {
            continue;
        }
        req_headers.add_view(field.name_view(), field.value_view(), field.lowcase_name, field.name_hash);
    }
    apply_options_headers(*heap, options, req_headers);
    remove_request_framing_headers(req_headers);
    if (websocket.active() && !prepare_upstream_websocket_headers(exchange, websocket, req_headers)) {
        co_return error_exn(*heap, "http.proxyPass: invalid websocket handshake headers");
    }

    const std::string_view method_sv = field_string(*heap, options, "method", 6);
    if (websocket.active() && !method_sv.empty() &&
        resolve_http_method(method_sv, fiber::http::HttpMethod::Unknown) != fiber::http::HttpMethod::Get) {
        co_return error_exn(*heap, "http.proxyPass: websocket method must be GET");
    }
    fiber::http::HttpMethod method = exchange.method();
    if (websocket.active()) {
        method = fiber::http::HttpMethod::Get;
    } else if (!method_sv.empty()) {
        method = resolve_http_method(method_sv, exchange.method());
    }

    RequestTarget target;
    if (!build_request_target(*heap, options, exchange.uri().path, exchange.uri().query, target)) {
        co_return AbiResult::abort(ScriptAbortReason::OutOfMemory);
    }

    bool req_end_stream = true;
    const fiber::http::HttpBodySpec req_body =
            websocket.active() ? fiber::http::HttpBodySpec::None() : detect_request_body(exchange, req_end_stream);
    if (websocket.active()) {
        req_end_stream = true;
    }
    // Announcing a body that can no longer be sent would leave the upstream waiting for it.
    if (!req_end_stream && ctx->request_body_consumed()) {
        co_return error_exn(*heap, "http.proxyPass: request body already consumed");
    }

    fiber::http::Http1RequestHead head;
    head.method = method;
    head.target = target.view;
    head.headers = &req_headers;
    head.body = req_body;

    auto acq = co_await acquire_and_connect(services, *target_opt, timeout);
    if (!acq) {
        co_return error_exn(*heap, "http.proxyPass: acquire upstream connection failed");
    }
    AcquiredConnection &ac = *acq;
    fiber::http::ClientHttp1Exchange upstream(*ac.conn, exchange.pool());

    auto send_result = co_await upstream.send_header(head, req_end_stream, timeout);
    target.storage = {};
    if (!send_result) {
        co_return error_exn(*heap, "http.proxyPass: send request header failed");
    }
    // A body may pause for longer than it takes to reach the upstream, so a short timeout does
    // not bound it, in either direction.
    const std::chrono::milliseconds body_timeout = std::max(timeout, kBodyIdleTimeout);

    if (!req_end_stream) {
        ctx->mark_request_body_consumed();
        const ScriptRequestBody request_body = ctx->request_body();
        for (;;) {
            auto body_result = co_await request_body.read(kBodyChunkSize, body_timeout);
            if (!body_result) {
                (void) upstream.abort(body_result.error());
                co_return error_exn(*heap, "http.proxyPass: read request body failed");
            }
            const bool last = body_result->complete();
            auto write_result = co_await upstream.write_all(std::move(*body_result), timeout);
            if (!write_result) {
                co_return error_exn(*heap, "http.proxyPass: write request body failed");
            }
            if (last) {
                break;
            }
        }
    }

    const fiber::http::Http1ResponseHead *resp_head = nullptr;
    for (;;) {
        auto read_result = co_await upstream.read_header(timeout);
        if (!read_result) {
            co_return error_exn(*heap, "http.proxyPass: read response header failed");
        }
        if ((*read_result)->status_code == 101 || !(*read_result)->is_informational()) {
            resp_head = *read_result;
            break;
        }
    }

    if (resp_head->status_code == 101) {
        if (!valid_websocket_upgrade_response(*resp_head, websocket)) {
            co_return error_exn(*heap, "http.proxyPass: invalid websocket upgrade response");
        }
        auto switch_result = upstream.switch_to_raw_stream();
        if (!switch_result) {
            co_return error_exn(*heap, "http.proxyPass: switch websocket stream failed");
        }

        fiber::http::HttpHeaders resp_headers(exchange.pool());
        build_downstream_websocket_headers(*resp_head, resp_headers, websocket);
        apply_options_response_headers(*heap, options, resp_headers);
        finalize_downstream_websocket_headers(resp_headers, websocket);

        auto response_header_result = co_await ctx->response_writer().send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = websocket.extended_connect() ? 200 : 101,
                .reason = websocket.extended_connect() ? std::string_view{} : resp_head->reason,
                .headers = &resp_headers,
                .body = fiber::http::HttpBodySpec::Raw(),
                .connection_mode = fiber::http::ResponseConnectionMode::Auto,
                .end_stream = false,
        });
        if (!response_header_result) {
            (void) upstream.abort(response_header_result.error());
            co_return error_exn(*heap, "http.proxyPass: send websocket response header failed");
        }
        ctx->mark_response_sent();

        co_await relay_websocket_tunnel(exchange, upstream, timeout, timeout);
        co_return AbiResult::success(JsValue::make_integer(resp_head->status_code));
    }

    // Build downstream response headers (hop-by-hop filtered) + responseHeaders overrides.
    fiber::http::HttpHeaders resp_headers(exchange.pool());
    for (const fiber::http::HttpHeaders::HeaderField &field: resp_head->headers) {
        if (field.name_len == 0 || should_skip_hop_by_hop_header(resp_head->headers, field)) {
            continue;
        }
        resp_headers.add_view(field.name_view(), field.value_view(), field.lowcase_name, field.name_hash);
    }
    apply_options_response_headers(*heap, options, resp_headers);

    const bool no_body = response_has_no_body(method, resp_head->status_code);
    std::size_t response_content_length = 0;
    const bool has_content_length =
            !no_body &&
            parse_decimal(resp_head->headers.get("content-length", kContentLengthHash), response_content_length);
    fiber::http::HttpBodySpec response_body = fiber::http::HttpBodySpec::Auto();
    if (no_body) {
        response_body = fiber::http::HttpBodySpec::None();
    } else if (has_content_length) {
        response_body = fiber::http::HttpBodySpec::ContentLength(response_content_length);
    }

    const bool flush = field_bool(*heap, options, "flush", 5, false);

    auto response_header_result = co_await ctx->response_writer().send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = resp_head->status_code,
            .reason = resp_head->reason,
            .headers = &resp_headers,
            .body = response_body,
            .connection_mode = fiber::http::ResponseConnectionMode::Auto,
            .end_stream = no_body || (has_content_length && response_content_length == 0),
    });
    if (!response_header_result) {
        co_return error_exn(*heap, "http.proxyPass: send response header failed");
    }
    ctx->mark_response_sent();

    if (no_body) {
        (void) co_await upstream.discard_response_body(timeout);
        co_return AbiResult::success(JsValue::make_integer(resp_head->status_code));
    }
    if (has_content_length && response_content_length == 0) {
        co_return AbiResult::success(JsValue::make_integer(resp_head->status_code));
    }

    const fiber::http::HttpBodyPipeOptions pipe_options{
            .buffer_size = fiber::http::kDefaultBodyPipeBufferSize,
            .low_water = flush ? fiber::http::kUnbufferedBodyPipeLowWater : fiber::http::kDefaultBodyPipeLowWater,
            .read_timeout = body_timeout,
            .write_timeout = kResponseBodyWriteTimeout,
    };
    auto pipe_result = co_await fiber::http::pipe_http_body(
            fiber::http::make_http_body_pipe_reader(upstream),
            fiber::http::make_http_body_pipe_writer(ctx->response_writer()), pipe_options);
    if (!pipe_result) {
        if (pipe_result.error().phase == fiber::http::HttpBodyPipePhase::Read) {
            co_return error_exn(*heap, "http.proxyPass: read response body failed");
        }
        if (pipe_result.error().phase == fiber::http::HttpBodyPipePhase::Write) {
            co_return error_exn(*heap, "http.proxyPass: write response body failed");
        }
        co_return error_exn(*heap, "http.proxyPass: invalid response body stream");
    }
    co_return AbiResult::success(JsValue::make_integer(resp_head->status_code));
}

// ---- HttpDirectiveDef ----

HttpDirectiveDef::HttpDirectiveDef(HttpTargetSpec target) noexcept : target_(std::move(target)) {
    request_callable_.kind = Library::HostCallable::Kind::AsyncFunction;
    request_callable_.async_function = &http_request_fn;
    request_callable_.userdata = this;
    request_callable_.debug_name = "http.request";
    proxy_pass_callable_.kind = Library::HostCallable::Kind::AsyncFunction;
    proxy_pass_callable_.async_function = &http_proxy_pass_fn;
    proxy_pass_callable_.userdata = this;
    proxy_pass_callable_.debug_name = "http.proxyPass";
}

Library::FunctionMatchResult HttpDirectiveDef::resolve_func(std::string_view /*directive*/,
                                                            std::string_view /*function*/,
                                                            const Library::FunctionMatchRequest & /*request*/,
                                                            const Library & /*library*/) const {
    return Library::FunctionMatchResult::not_found();
}

Library::FunctionMatchResult HttpDirectiveDef::resolve_async_func(std::string_view /*directive*/,
                                                                  std::string_view function,
                                                                  const Library::FunctionMatchRequest &request,
                                                                  const Library & /*library*/) const {
    const Library::HostCallable *callable = nullptr;
    if (function == "request") {
        callable = &request_callable_;
    } else if (function == "proxyPass") {
        callable = &proxy_pass_callable_;
    } else {
        return Library::FunctionMatchResult::not_found();
    }
    if (request.has_spread || request.known_argc > 1) {
        return Library::FunctionMatchResult::arity_mismatch();
    }
    Library::FunctionSignature sig{};
    sig.required_argc = static_cast<std::uint16_t>(request.known_argc);
    sig.fixed_argc = static_cast<std::uint16_t>(request.known_argc);
    sig.variadic = false;
    return Library::FunctionMatchResult::found(callable, sig, nullptr, 0);
}

} // namespace fiber::http_script
