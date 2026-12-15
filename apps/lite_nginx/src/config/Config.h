#ifndef FIBER_LITE_NGINX_CONFIG_CONFIG_H
#define FIBER_LITE_NGINX_CONFIG_CONFIG_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <fiber/http/HttpBodyPipe.h>
#include "Ast.h"

namespace fiber::lite_nginx::config {

enum class LoggingLevel : unsigned char {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
};

enum class LogAppenderKind : unsigned char {
    File,
    Console,
};

enum class LogConsoleStream : unsigned char {
    Stdout,
    Stderr,
};

struct LogRotationConfig {
    std::uint64_t max_file_size = 0;
    std::string archive_name;
    std::uint32_t max_archives = 0;
};

struct LogAppenderConfig {
    SourceLocation location;
    std::string name;
    LogAppenderKind kind = LogAppenderKind::File;
    std::string path;
    std::uint32_t file_mode = 0644;
    std::size_t buffer_size = 0;
    std::chrono::milliseconds flush_interval{0};
    LoggingLevel min_level = LoggingLevel::Trace;
    LoggingLevel max_level = LoggingLevel::Fatal;
    LogConsoleStream stream = LogConsoleStream::Stderr;
    std::optional<LogRotationConfig> rotation;
};

struct LoggerRuleConfig {
    SourceLocation location;
    std::string name;
    std::optional<LoggingLevel> level;
    std::optional<unsigned> verbosity;
    std::vector<std::string> appenders;
    bool additive = true;
};

struct RootLoggerConfig {
    SourceLocation location;
    LoggingLevel level = LoggingLevel::Info;
    unsigned verbosity = 0;
    std::vector<std::string> appenders;
};

struct LoggingConfig {
    SourceLocation location;
    std::vector<LogAppenderConfig> appenders;
    std::vector<LoggerRuleConfig> loggers;
    RootLoggerConfig root;
    bool configured = false;
};

// Global keepalive connection pool shared across all upstreams (one pool, keyed by peer).
// `steal` controls cross-loop connection sharing: Auto resolves at runtime-build time to
// (worker_processes > 1); On uses the stealable pool (idle connections shared across worker
// loops); Off uses per-loop local pools (no cross-loop reuse).
enum class PoolSteal : unsigned char {
    Auto,
    On,
    Off,
};

struct ConnectionPoolConfig {
    std::size_t keepalive_size = 32; // max idle connections per peer group; 0 disables pooling globally
    std::chrono::milliseconds keepalive_timeout{30000}; // idle timeout
    PoolSteal steal = PoolSteal::Auto;
    // 0 => derive from keepalive_size (keepalive_size * 64, the historical default). Caps the
    // total idle connections across all peer groups in one pool.
    std::size_t max_idle_total = 0;
    // 0 => use the built-in default (16). Initial slot capacity of the per-group hash table.
    std::size_t initial_group_capacity = 0;
};

struct HeaderOverride {
    std::string name;
    std::string lowercase_name;
    std::string value;
    // True when `value` contains ${...} and is compiled to a template script at runtime-build
    // (evaluated per request). False => `value` is a literal copied as-is.
    bool is_template = false;
};

struct ProxyBufferingSettings {
    std::size_t buffer_size = fiber::http::kDefaultBodyPipeBufferSize;
    // The body pipe's unbuffered mode is the post-inheritance representation of `proxy_buffering off`.
    std::size_t low_water = fiber::http::kUnbufferedBodyPipeLowWater;

    [[nodiscard]] bool enabled() const noexcept { return low_water != fiber::http::kUnbufferedBodyPipeLowWater; }
};

struct ProxySettings {
    std::optional<std::chrono::milliseconds> connect_timeout;
    std::optional<std::chrono::milliseconds> read_timeout;
    std::optional<std::chrono::milliseconds> send_timeout;
    std::vector<HeaderOverride> set_headers;
    ProxyBufferingSettings buffering;
    bool close_on_client_abort = false;
};

struct GzipSettings {
    bool enabled = false;
    bool any_type = false;
    std::vector<std::string> types{"text/html"};
    std::size_t min_length = 20;
    int compression_level = 1;
};

struct MimeTypeMapping {
    std::string extension;
    std::string mime_type;
};

inline constexpr std::size_t kDefaultStaticReadChunkSize = static_cast<std::size_t>(32) * 1024;
inline constexpr std::size_t kMinStaticReadChunkSize = static_cast<std::size_t>(4) * 1024;
inline constexpr std::size_t kMaxStaticReadChunkSize = static_cast<std::size_t>(4) * 1024 * 1024;
inline constexpr std::size_t kMaxMimeExtensionLength = 32;

struct StaticSettings {
    std::string default_type = "application/octet-stream";
    std::vector<MimeTypeMapping> mime_types;
    std::string cache_control;
    std::chrono::milliseconds send_timeout{60000};
    std::size_t read_chunk_size = kDefaultStaticReadChunkSize;
};

struct StaticFileCandidateConfig {
    std::string source;
    bool is_template = false;
};

struct StaticFileConfig {
    SourceLocation location;
    std::string root_dir;
    std::vector<StaticFileCandidateConfig> candidates;
};

struct ListenAddress {
    SourceLocation location;
    std::string host;
    std::uint16_t port = 0;
    bool has_host = false;
    bool tls = false;
    bool http3 = false;
};

struct UpstreamServerConfig {
    SourceLocation location;
    std::string host;
    std::uint16_t port = 0;
    std::uint32_t weight = 1;
    bool tls = false; // derived from the per-server scheme prefix (https:// = true)
};

struct UpstreamConfig {
    std::string name;
    std::vector<UpstreamServerConfig> servers;
    std::optional<std::chrono::milliseconds> connect_timeout;
    std::optional<std::chrono::milliseconds> read_timeout;
    std::optional<std::chrono::milliseconds> send_timeout;
};

enum class ProxyPassKind : unsigned char {
    NamedUpstream,
    Direct,
};

struct ProxyPassTarget {
    ProxyPassKind kind = ProxyPassKind::NamedUpstream;
    std::string upstream_name;
    std::string host;
    std::uint16_t port = 0;
    bool tls = false;
    SourceLocation location;
};

struct RewritePathConfig {
    SourceLocation location;
    std::string source;
    bool is_template = false;
};

enum class AccessLogKind : unsigned char {
    Off,
    Template,
};

struct AccessLogConfig {
    SourceLocation location;
    AccessLogKind kind = AccessLogKind::Off;
    std::string logger_name;
    std::string message_template;
};

enum class LocationKind : unsigned char {
    Proxy,
    Script,
    StaticFile,
};

// A script request's GC heap is capped here unless configured otherwise; 0 means unlimited.
inline constexpr std::size_t kDefaultScriptMaxHeapSize = static_cast<std::size_t>(64) * 1024 * 1024;

struct LocationConfig {
    SourceLocation location;
    // The url pattern handed verbatim to RoutePathMatcher: a bare static pattern matches
    // exactly that path; `:name` captures one segment; `*name`/`*` is a trailing wildcard.
    // No `=` exact modifier and no auto prefix-shorthand -- the pattern is the match spec.
    std::string pattern;
    LocationKind kind = LocationKind::Proxy;
    ProxyPassTarget proxy_pass;
    std::optional<RewritePathConfig> rewrite_path;
    std::string script_file;
    StaticFileConfig static_file;
    ProxySettings proxy;
    GzipSettings gzip;
    StaticSettings static_settings;
    std::size_t client_max_body_size = 0;
    std::size_t script_max_heap_size = kDefaultScriptMaxHeapSize;
    bool reuse_connection = true;
    // nullopt inherits the enclosing server; Off explicitly disables an inherited log.
    std::optional<AccessLogConfig> access_log;
};

struct ServerConfig {
    SourceLocation location;
    std::vector<std::string> server_names;
    std::string certificate;
    std::string certificate_key;
    ProxySettings proxy_defaults;
    GzipSettings gzip;
    StaticSettings static_settings;
    std::size_t client_max_body_size = 0;
    std::size_t script_max_heap_size = kDefaultScriptMaxHeapSize;
    std::vector<LocationConfig> locations;
    // nullopt inherits the enclosing http block; Off explicitly disables an inherited log.
    std::optional<AccessLogConfig> access_log;
};

struct HttpConfig {
    std::vector<ListenAddress> listens;
    std::vector<UpstreamConfig> upstreams;
    std::vector<ServerConfig> servers;
    ConnectionPoolConfig connection_pool;
    GzipSettings gzip;
    StaticSettings static_settings;
    std::size_t file_io_threads = 0;
    std::size_t client_max_body_size = 0;
    std::size_t script_max_heap_size = kDefaultScriptMaxHeapSize;
    std::string quic_qlog_dir;
    std::uint32_t quic_qlog_sample_rate = 1;
    // nullopt and Off both resolve to disabled at the root http scope.
    std::optional<AccessLogConfig> access_log;
};

struct MainConfig {
    std::size_t worker_processes = 1;
    LoggingConfig logging;
    HttpConfig http;
};

} // namespace fiber::lite_nginx::config

#endif // FIBER_LITE_NGINX_CONFIG_CONFIG_H
