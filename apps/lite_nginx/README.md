# lite-nginx

`lite-nginx` is a lightweight reverse proxy under `apps/` that uses
nginx-style directive/block syntax, with a smaller and intentionally
non-compatible V1 feature set.

The top-level config layout is nginx-like, but `location` matching is backed by
`RoutePathMatcher` rather than nginx's native location engine. That difference
is intentional and affects both supported syntax and matching behavior.

## Status

- Config parsing, semantic validation, runtime compilation, reverse proxy
  forwarding, script execution, and static file serving are implemented.
- The current executable can bind configured listeners, select `server` by
  exact `Host`, match `location`, and proxy to upstream HTTP/1.1 backends.
- Named upstreams support round-robin peer selection. Direct and named targets
  use the global keepalive connection pool by default.

## Build

```bash
cmake -S . -B build -DFIBER_BUILD_APPS=ON
cmake --build build --target fiber_app_lite_nginx
```

## Run

Validate the bundled sample config:

```bash
./build/apps/lite_nginx --check-config
```

Run the bundled sample config:

```bash
./build/apps/lite_nginx
```

Validate a custom config file:

```bash
./build/apps/lite_nginx --check-config --config /path/to/lite_nginx.conf
```

## Goals

- Build a runnable reverse-proxy app on top of the existing fiber HTTP stack.
- Use nginx-style directive/block syntax for configuration files.
- Keep the first version small, explicit, and easy to validate.
- Reuse `Server` with HTTP endpoints, HTTP/1 clients, and connection pool modules.

## Non-Goals For V1

- Full nginx compatibility.
- Variable support such as `$host`, `$remote_addr`, or `$request_uri`.
- `rewrite`, `if`, regex `location`, or dynamic config reload.
- DNS-based upstream resolution.
- Cache, upstream HTTP/2, or active health checks.
- Full logging subsystem compatibility with nginx.

## V1 Functional Scope

- Accept downstream HTTP/1.1 requests on non-TLS listeners.
- Accept downstream HTTPS requests on TLS listeners.
- Negotiate HTTP/1.1 or HTTP/2 automatically on TLS listeners via ALPN.
- Accept downstream HTTP/3 on TLS listeners configured with `http3`.
- Proxy to upstream HTTP/1.1 backends.
- Proxy WebSocket tunnels automatically through `proxy_pass`, accepting HTTP/1.1
  Upgrade and HTTP/2 or HTTP/3 Extended CONNECT downstream requests.
- Support multiple `server` blocks.
- Support shared `http`-level listeners reused by all `server` blocks.
- Support `server_name` exact matching.
- Support `location` patterns through `RoutePathMatcher`: a bare pattern matches
  exactly that path, `:name` captures one segment, and `*name`/`*` is a trailing
  wildcard.
- Support upstream groups with round-robin selection.
- Support direct static upstream targets such as `http://127.0.0.1:9001` and
  `https://example.com`.
- Support named upstream targets such as `upstream://backend`.
- Use the global keepalive connection pool by default; a location can opt out
  with `reuse_connection off;`.
- Rewrite the upstream request path independently with `rewrite_path`.
- Optionally close the active upstream connection when the downstream response
  channel is aborted.
- Support request/response streaming instead of whole-body buffering.
- Optionally gzip eligible responses across downstream HTTP/1.1, HTTP/2, and HTTP/3.
- Serve static files with multi-candidate fallback, MIME resolution,
  conditional caching (`ETag`/`Last-Modified`/`304`), byte-range responses
  (`206`/`416`), and async thread-pool streaming.
- Map upstream connect/read/write failures into standard gateway errors.

## Supported Configuration Syntax

The config file follows nginx-style directives:

```nginx
directive arg1 arg2 ...;

block_name arg1 arg2 ... {
    child_directive ...;
}
```

Supported lexical rules:

- `#` starts a comment until end of line.
- Quoted strings are allowed.
- Unquoted words are allowed for normal directive arguments.
- Braces and semicolons follow nginx-style layout.

### File Paths and `include`

Paths referenced by a config directive - `script_file`, `static_file` root
directory, `certificate`, `certificate_key`, and the target of `include` - are
resolved as:

- **Absolute** paths (leading `/`) are used as-is.
- **Relative** paths are resolved against the directory of the config file that
  contains the directive, **not** the process working directory. The bundled
  `conf/lite_nginx.conf` therefore uses paths like `scripts/health.js` (next to
  the conf) regardless of where the binary is launched from.

`include <path>;` splices another config file's top-level directives in place of
the directive, anywhere a directive list is valid (top-level, or inside `http`,
`server`, `location`, `upstream`, `connection_pool`). An included file's own
paths and nested `include`s resolve relative to the included file, and include
cycles are detected and rejected.

## Supported Directives In V1

Top level:

- `worker_processes <n>;`
- `logging { ... }` - configure console/file appenders and hierarchical loggers.
- `http { ... }`
- `include <path>;` - splice another config file's top-level directives here (valid
  in any directive-list context: top-level, `http`, `server`, `location`, `upstream`,
  `connection_pool`). See "File Paths and `include`" above.

`http` block:

- `access_log <logger-name> "<script-template>";` or `access_log off;` - select the logger
  category and synchronous message template; inherited by `server` and `location`.
- `client_max_body_size <size>;` - request-body limit inherited by `server` and `location`.
- `script_max_heap_size <size>;` - script GC heap limit inherited by `server` and `location`.
- `gzip on|off;`, `gzip_types <mime-type>...;`, `gzip_min_length <size>;`, and
  `gzip_comp_level <1..9>;` - response compression settings inherited independently by
  `server` and `location`.
- `file_io_threads <n>;` - worker thread count for the async static-file I/O pool
  (started only when at least one `static_file` location is configured; defaults to
  `clamp(worker_processes, 2, 4)`).
- `default_type <mime-type>;`, `types { <mime-type> <ext>...; }`,
  `static_cache_control <value>|off;`, `static_send_timeout <duration>;`, and
  `static_read_chunk_size <size>;` - static-file settings inherited by `server` and
  `location`.
- `listen <port>;`
- `listen <port> ssl;`
- `listen <port> ssl http3;`
- `listen <port> ssl quic;`
- `listen <ip:port>;`
- `listen <ip:port> ssl;`
- `listen <ip:port> ssl http3;`
- `listen <ip:port> ssl quic;`
- `upstream <name> { ... }`
- `connection_pool { ... }` — global keepalive pool shared across all upstreams and script
  targets (keyed by peer). The block is optional and defaults to 32 idle connections per peer.
  `keepalive_size <n>;` (idle per peer; 0 disables pooling globally, falling back to transient
  connections), `keepalive_timeout <duration>;`, and `steal on|off|auto;`
  (cross-loop idle-connection sharing: `auto` = on when `worker_processes > 1`). `steal on` uses
  one pool whose idle connections can be borrowed across worker loops; `steal off` gives each
  worker loop its own local pool (no cross-loop reuse). `max_idle_total <n>;` caps the total
  idle connections across all peer groups in one pool (0 or omitted => `keepalive_size * 64`);
  `initial_group_capacity <n>;` seeds the per-group hash table (0 or omitted => 16).
- `server { ... }`

`upstream` block:

- `server [<scheme>://]<host:port> [weight=<n>];` — `scheme` is `http://` (default, may be
  omitted) or `https://`; it selects TLS for the peer and is baked into the pool key. `host` may
  be an IP literal (config-time dial target, no DNS) or a hostname (resolved via DNS at connect
  time on the worker loop that needs a fresh connection; the pooled identity stays the host name).
  An `https://` server must use a hostname: it is sent as the TLS server name (SNI), which cannot
  carry an IP literal, so `server https://10.0.0.1:443;` is rejected at startup.
  `weight` drives smooth weighted round-robin peer selection (default 1). Upstreams carry only
  peers + weight + scheme; pool sizing lives in `connection_pool`.
- `connect_timeout <duration>;`
- `read_timeout <duration>;`
- `send_timeout <duration>;`

`server` block:

- `access_log <logger-name> "<script-template>";` or `access_log off;`
- `client_max_body_size <size>;`
- `script_max_heap_size <size>;`
- `gzip on|off;`, `gzip_types <mime-type>...;`, `gzip_min_length <size>;`, and
  `gzip_comp_level <1..9>;`
- `default_type <mime-type>;`, `types { <mime-type> <ext>...; }`,
  `static_cache_control <value>|off;`, `static_send_timeout <duration>;`, and
  `static_read_chunk_size <size>;`
- `server_name <name> [name ...];`
- `certificate <path>;`
- `certificate_key <path>;`
- `location <pattern> { ... }`
- `proxy_connect_timeout <duration>;`
- `proxy_read_timeout <duration>;`
- `proxy_send_timeout <duration>;`
- `proxy_set_header <name> <literal>;`
- `proxy_close_on_client_abort on|off;` - inherited by proxy locations; default `off`.
- `proxy_buffering on|off;` or `proxy_buffering <buffer-size> <low-water>;` - inherited by
  proxy locations; default `off`.

`location` block:

- `access_log <logger-name> "<script-template>";` or `access_log off;`
- `client_max_body_size <size>;`
- `script_max_heap_size <size>;`
- `gzip on|off;`, `gzip_types <mime-type>...;`, `gzip_min_length <size>;`, and
  `gzip_comp_level <1..9>;`
- `proxy_pass upstream://<upstream_name>;`
- `proxy_pass http://<host>[:port];`
- `proxy_pass https://<host>[:port];` - `host` must be a hostname (sent as SNI), not an IP literal.
- `rewrite_path <literal-or-template>;` - replace only the upstream path; the original
  query string is preserved.
- `reuse_connection on|off;` - use or bypass the global pool for this location; default `on`.
- `proxy_connect_timeout <duration>;`
- `proxy_read_timeout <duration>;`
- `proxy_send_timeout <duration>;`
- `proxy_set_header <name> <literal>;`
- `proxy_close_on_client_abort on|off;`
- `proxy_buffering on|off;`
- `proxy_buffering <buffer-size> <low-water>;`
- `script_file <path>;` - handle the request with a compiled script instead of proxying
  (mutually exclusive with `proxy_pass` and `static_file`).
- `static_file <root_dir> <file_path> [fallback_path ...];` - serve a regular file
  beneath the static directory `<root_dir>`, trying each candidate path in order
  (mutually exclusive with `proxy_pass` and `script_file`).
- `default_type <mime-type>;`, `types { <mime-type> <ext>...; }`,
  `static_cache_control <value>|off;`, `static_send_timeout <duration>;`, and
  `static_read_chunk_size <size>;`

`proxy_read_timeout` (default `60s`) is shared by upstream response reads and
client request-body reads while forwarding a `proxy_pass` upload. An upstream
`read_timeout` inherited by the location has the same effect. It limits each
read's idle wait, not the total upload duration: clients may upload for longer
as long as they keep making progress within the timeout. A stalled upload
aborts the upstream exchange and returns `408 Request Timeout`; HTTP/1 also
closes the client connection because the request body is incomplete. HTTP/2
and HTTP/3 finish the affected response stream. There is no separate
`client_body_timeout` directive, so choose the shared value to accommodate
both upstream response latency and pauses in client uploads.

`proxy_buffering on` uses a 64 KiB response-body buffer with a 48 KiB low-water mark. The
two-size form is a lite-nginx extension and enables buffering with explicit values, for example
`proxy_buffering 64k 48k;`. The proxy reads while fewer than `low-water` bytes are buffered, writes
while at least `low-water` bytes remain, and resumes reading after a partial write drops below the
mark. At upstream EOF it writes the remaining payload and completion marker regardless of the
water level. Data below the low-water mark may wait for more upstream data or EOF, so streaming and
SSE locations should use `proxy_buffering off`. The off mode drains and flushes each upstream read
before starting the next; when gzip is active, that flush uses `Z_SYNC_FLUSH`, matching nginx's
non-buffered proxy behavior. Buffering is memory-only and does not spill to a temporary file.

`client_max_body_size` accepts bytes or a `k`/`m` suffix (case-insensitive). It may be set in
`http`, `server`, or `location`; the closest setting wins. The lite-nginx default is `0`
(unlimited) for backward compatibility, unlike nginx's 1 MiB default, and an explicit `0` also
disables the limit. A known `Content-Length` above the limit is rejected with 413 before an
upstream connection is acquired. Streaming or chunked bodies are checked incrementally and are
rejected as soon as the limit is crossed.

`script_max_heap_size` limits a script request's GC heap, for everything the script allocates; an
allocation past it fails as out of memory. It accepts the same sizes and scoping as
`client_max_body_size`; the default is 64 MiB and `0` disables the limit. The limit applies per
request, not per process. `req.readBinary()` and `req.readJson()` refuse a body that does not fit
with a catchable exception. JSON counts as what it decodes to, typically several times the size of
the text and up to about 40 times for documents made of empty containers. A body read by
`req.readBinary()` without a `Content-Length` is held outside the heap until it is complete, so its
peak memory can reach about twice the limit. Set `client_max_body_size` as well: a refused body is
still read and discarded before the script continues.

For HTTP/1.1 `Expect: 100-continue`, lite-nginx sends `100 Continue` lazily when the selected
proxy or script first reads an allowed body. A request whose known length is already too large
receives only the final 413. `Expect` is terminated at lite-nginx and is not copied to direct
proxy requests or script `http.proxyPass` requests.

Proxy read/send timeouts default to 60 seconds. In lite-nginx, `proxy_send_timeout` is also the
timeout for writing a proxied response body to the downstream client.

### Gzip Response Compression

Gzip is off by default. When enabled, each directive inherits independently from `http` through
`server` to `location`. Defaults are `gzip_types text/html`, `gzip_min_length 20`, and
`gzip_comp_level 1`. A `gzip_types` declaration keeps `text/html` and adds the listed MIME types;
`gzip_types *` matches every response content type.

Compression requires a 200, 403, or 404 response with a body, an eligible content type, and an
`Accept-Encoding` value that permits gzip. An explicit `gzip;q=0` overrides `*`; MIME parameters
and case are ignored for matching. Responses with an existing non-empty `Content-Encoding`, raw
streams/WebSocket upgrades, HEAD/204/304 responses, and requests or responses carrying
`Cache-Control: no-transform` pass through unchanged. Unknown response lengths are eligible;
known lengths below `gzip_min_length` are not.

For a compressed response, lite-nginx adds `Content-Encoding: gzip` and `Vary: Accept-Encoding`,
removes `Content-Length` and `Accept-Ranges`, and weakens a valid strong ETag. HTTP/1.1 selects
chunked framing while HTTP/2 and HTTP/3 use their native stream completion. Compression is
incremental and backpressure-aware. `proxy_buffering off` and script `proxyPass({flush: true})`
issue `Z_SYNC_FLUSH` after each non-final upstream read so small streaming updates are emitted
without waiting for the gzip output buffer to fill. `gzip_static`, `gunzip`, `gzip_buffers`,
`gzip_disable`, `gzip_proxied`, and `gzip_vary` are not supported.

Gzip is an application-owned response-writer decorator. The dispatcher passes the same explicit
writer through generated responses, scripts, `http.proxyPass`, direct proxying, static files, and
body piping; the shared `HttpExchange` and its HTTP/1.1, HTTP/2, and HTTP/3 transports remain
unaware of gzip and receive only the transformed headers and bytes.

### Static File Serving

A `static_file` location serves regular files from a fixed root directory using one or more
candidate relative paths:

```nginx
location /docs/*tail {
    static_file ./public/docs "${$path.tail}" "${$path.tail}/index.html";
}

location /*tail {
    static_file ./dist "${$path.tail}" "${$path.tail}/index.html" "index.html";
    static_cache_control "public, max-age=300";
}
```

- **Root directory**: the first argument must be a static path (no variables). Relative paths
  resolve against the directory of the config file containing the directive. Root directories are
  deduplicated and pre-opened as `O_DIRECTORY` descriptors at server startup (`--check-config`
  validates syntax and templates without requiring the directories to exist yet).
- **Candidate paths & fallback**: each argument after `<root_dir>` may be a literal or a
  synchronous `${...}` script template (compiled with `RouteScriptExtension`, so `$path.<name>`
  captures are checked at compile time). Candidates are tried in order: the first existing regular
  file (`S_ISREG`) is served. Missing files, empty paths, and directories advance to the next
  candidate; if none match, `404 Not Found` is returned. This single mechanism covers direct
  lookups, directory index files (`"${$path.tail}/index.html"`), conditional JS expressions, and
  SPA fallback (`"index.html"`).
- **Path containment & security**: each evaluated candidate strips leading `/` and collapses
  repeated `/`, and immediately rejects NUL bytes or `..` segments with `403 Forbidden` without
  falling back to later candidates. File opens run relative to the pre-opened root `dirfd` using
  Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` (automatically falling back to
  component-wise `openat(..., O_NOFOLLOW)` if `openat2` is unavailable, in which case all symlinks
  including in-root symlinks return `403 Forbidden`). Symlinks escaping the
  root directory, permission errors (`EACCES`), and non-regular files (such as FIFOs or devices,
  opened with `O_NONBLOCK` to avoid blocking) return `403 Forbidden`.
- **HTTP methods & headers**: only `GET` and `HEAD` are allowed; other methods return
  `405 Method Not Allowed` with `Allow: GET, HEAD`. `HEAD` returns matching response headers
  without reading file data (omitting `Content-Length` when the corresponding `GET` would be
  gzip-compressed).
- **MIME types**: resolved from the actually matched file's extension (case-insensitive) via an
  inherited `types { <mime-type> <ext>...; }` override map, then a built-in table of common web
  types, falling back to `default_type` (default `application/octet-stream`).
- **Caching & conditional requests**: responses include `ETag` (`"<hex-mtime>-<hex-size>"`),
  `Last-Modified` (IMF-fixdate), `Accept-Ranges: bytes`, and optional `Cache-Control` via
  `static_cache_control` (`off` clears an inherited value). `If-None-Match` (weak comparison,
  including `*` and gzip-weakened `W/"..."` tags) takes precedence over `If-Modified-Since` per
  RFC 9110 and returns `304 Not Modified`.
- **Byte ranges & gzip**: single byte ranges (`Range: bytes=start-end`, `bytes=start-`,
  `bytes=-suffix`) with optional `If-Range` (strong ETag or exact HTTP-date) return
  `206 Partial Content` with `Content-Range`, or `416 Range Not Satisfiable` (`Content-Range:
  bytes */<size>`) when unsatisfiable. When `gzip` is enabled, eligible `200` responses compress
  transparently (weakening the strong ETag and stripping `Accept-Ranges`), while `206` bypasses
  compression and `304`/`HEAD` emit consistent `ETag`, `Vary`, and length metadata.
- **Async I/O & streaming**: blocking file operations (`openat2`, `fstat`, `pread`) run on an
  internal `FileThreadPool` (`file_io_threads`) so worker event loops (including HTTP/2 and HTTP/3
  QUIC timers) never block on disk I/O. Bodies stream in fixed chunks (`static_read_chunk_size`,
  default `32k`, range `4k`..`4m`) with `static_send_timeout` (default `60s`) and backpressure.

## Logging

When `logging` is omitted, operational logs go to stderr and access logging is off by default.
File paths are resolved relative to the file containing the directive. `--check-config` validates
logging syntax and references without opening or creating the configured files.

```nginx
logging {
    appender access_file {
        type file;
        path logs/access.log;
        mode 0644;
        buffer_size 64k;
        flush_interval 200ms;
        rotate_size 256m;
        archive_name "{base}.{utc}.{seq}";
        rotate_keep 14;
        min_level info;
        max_level info;
    }

    appender stderr {
        type console;
        stream stderr;
        min_level warn;
    }

    logger lite_nginx.access {
        level info;
        appender access_file;
        additive off;
    }

    root_logger {
        level info;
        appender stderr;
    }
}
```

An `appender` supports `type file|console`, `min_level`, and `max_level`. File appenders support
`path`, octal `mode`, and an optional `buffer_size` + `flush_interval` pair. Size-based rotation is
enabled by configuring `rotate_size`, `archive_name`, and `rotate_keep` together. Archive names are
created next to the active file; the pattern must contain `{base}` and `{seq}`, and may contain
`{utc}` for a `YYYYMMDDTHHMMSSZ` timestamp. `{seq}` is a monotonically increasing, zero-padded
sequence. Console appenders support `stream stdout|stderr`. A `logger` supports `level`,
`verbosity`, repeated `appender` references, and `additive on|off`; `root_logger` supports `level`,
`verbosity`, and appenders.

`access_log` takes a logger category followed by a script template string. For example:

```nginx
access_log lite_nginx.access "request_id=${$access.request_id} remote_addr=${$conn.remote_addr} method=${$req.method} path=${$req.path} status=${$access.status}";
```

The category is resolved through the normal hierarchical logging configuration. The template is
compiled while the runtime configuration is built and must be synchronous; use of an async
function such as `req.readJson()` rejects the configuration. It can use the regular dynamic
constants plus the fixed exchange constants `$req.*`, `$conn.*`, and `$tls.*`; access-only fields are
`$access.request_id`, `$access.server`, `$access.location`,
`$access.status`, `$access.body_bytes_sent`, `$access.request_time_us`, and `$access.outcome`.
Upstream fields are `$upstream.host`, `$upstream.port`, `$upstream.status`, `$upstream.time_us`,
and `$upstream.error`, and resolve to `null` when no upstream value is available. `access_log`
inherits from `http` to `server` to `location`; an explicit pair replaces the inherited pair and
`off` disables it.

Gzip fields are `$gzip.status` (`off`, `not_started`, `bypassed`, `active`, `compressed`, or
`failed`), `$gzip.used`, `$gzip.input_bytes`, `$gzip.output_bytes`, and `$gzip.ratio` (compressed
bytes divided by original bytes, or `null` when gzip was not used).

## Scripting

A `script_file` location runs an embedded JS-like script per request. The script reaches the
inbound request and the outbound response through host functions and can issue upstream HTTP
calls. See `conf/scripts/` for examples (`echo.js`, `inspect.js`, `vars.js`, `proxy.js`).

Request-side functions (sync unless noted): `req.getHeader([name])`, `req.getQuery([name])`,
`req.getUri`, `req.getPath`, `req.getQueryStr`, `req.getMethod`, `req.getCookie([name])`,
`req.readJson` (async), `req.readBinary` (async), `req.discardBody` (async).

Response-side functions: `resp.setHeader(name, value)`, `resp.addHeader(name, value)`,
`resp.sendJson(status, body)` (async), `resp.send(status[, body])` (async), `resp.addCookie(obj)`.

Dynamic route constants (`$namespace.key`, collected into an immutable per-location package at
compile time and bound by index at runtime -- see `conf/scripts/vars.js`):

- `$path.<name>` - a path variable captured by the location's pattern (e.g. `/api/:id` makes
  `$path.id` available). Referencing a name the pattern does not capture is a compile-time
  error (the script fails to load).
- `$query.<key>` - a query parameter (case-sensitive).
- `$header.<key>` - a request header, matched case-insensitively with `-` folded to `_`
  (e.g. `$header.x_forwarded_for` reads `X-Forwarded-For`).
- `$cookie.<key>` - a request cookie, same normalization as `$header`.

Fixed exchange constants are resolved by a separate immutable extension and read directly from
the current request without package slots:

- `$req.<field>` - one of `uri` / `method` / `path` / `query` / `host` (fixed set; unknown = compile
  error). `query` is the raw query string (empty when absent). `host` is the normalized request
  `Host` header (ASCII-lowercased, without `:port` or a single trailing `.`, preserving IPv6
  brackets `[...]`, and `""` when absent or invalid).
- `$conn.<field>` - one of `remote_addr` / `remote_port` / `local_addr` / `local_port` / `id` /
  `requests` / `stream_id` / `transport` (`tcp` / `tls` / `quic`) / `http_version` / `scheme` / `tls`.
  These values describe the accepted downstream connection and are also available to access-log
  templates. Exchange-owned strings are borrowed without copying; `remote_addr` and `local_addr` are
  formatted and cached in the request pool on first use.
- `$tls.<field>` - one of `version` / `cipher` / `sni` / `alpn` / `session_resumed` / `early_data`.
  Resolves to `null` on non-TLS connections (and `sni` / `alpn` resolve to `null` when absent).
  `version` and `cipher` use OpenSSL / Nginx names (e.g. `TLSv1.3`, `TLS_AES_128_GCM_SHA256`,
  `ECDHE-RSA-AES128-GCM-SHA256`).

Absent `$query`/`$header`/`$cookie` values resolve to `null` (not an error). `$path.<name>`
is always present for a matched route (the pattern captured it).

Upstream HTTP is pooled by default. The upstream host is bound once at compile time with a
directive; `svc.request` / `svc.proxyPass` are the only entry points (flat `http.request` /
`http.proxyPass` are not available):

```
directive svc = http "@backend";          // or http "http://1.2.3.4:8080"
let r = svc.request({path: "/items"});    // target pre-bound
let st = svc.proxyPass({});
```

An ad-hoc `https://` target must use a host name (`https://api.internal:8443`); an
`https://` URL with an IP-literal host fails to bind at compile time, because the TLS
handshake needs a server name for SNI.

- `svc.request(options)` - issue an upstream request and return
  `{status:int, headers?:object, body:binary}`. `options`: `url` (request path?query, e.g.
  `/items?q=1`; not a host) or `path` + `query` (string or object), `method`, `headers`, `body`
  (binary/string/object), `timeout` (ms), `includeHeaders`. Unless `headers` supplies `Host`,
  the request carries the target's authority: `host[:port]` for a URL target (default port
  omitted, IPv6 bracketed) or the upstream name for `@name`, as `proxy_pass` does.
- `svc.proxyPass(options)` - forward the inbound request to the bound upstream and stream its
  response back to the client; returns the upstream status code. `options`: `url` or
  `method`/`path`/`query` (default to the inbound values), `headers`, `responseHeaders` (set on
  the downstream response; `null` removes), `timeout`, `flush`, and `websocket`. Responses use a
  64 KiB buffer with a 48 KiB low-water mark by default; `flush: true` disables cross-read body
  aggregation so each upstream chunk is drained and flushed before reading the next one. With
  gzip active this performs `Z_SYNC_FLUSH`. Use it for SSE and other low-latency streaming
  responses. It does not add `X-Accel-Buffering: no` or disable an outer proxy's buffering. Set
  `websocket: true` to proxy an inbound HTTP/1.1 WebSocket Upgrade or
  HTTP/2/3 Extended CONNECT as a bidirectional tunnel. WebSocket mode always uses an upstream
  HTTP/1.1 GET Upgrade, rejects an explicit non-GET `method`, and uses `timeout` as the
  per-operation tunnel read/write timeout. Required handshake fields (`Connection`, `Upgrade`, and
  `Sec-WebSocket-Key`/`Sec-WebSocket-Accept`) are reasserted after `headers`/`responseHeaders`
  overrides.

The directive target is either a named upstream (`@backend` / `backend`) or an ad-hoc
`http(s)://host[:port]` URL; hostnames are resolved via DNS (IP literals skip DNS).

## Explicit V1 Restrictions

- `proxy_set_header` accepts literal values or synchronous `${...}` templates.
- `proxy_pass` accepts only a static connection target. Named targets use
  `upstream://name`; direct targets use `http://authority` or `https://authority`.
  A direct target cannot contain a path, query, fragment, or userinfo.
- `https://` targets and `https://` upstream servers must use a hostname; TLS to an
  IP literal (no server name for SNI) is not supported.
- `rewrite_path` accepts a literal absolute path or a synchronous `${...}` template.
  Its result must be a valid absolute URI path and cannot contain `?` or `#`.
- `static_file` requires a static root directory (no variables) followed by one or more literal or
  synchronous `${...}` relative path candidates. Multi-range `Range` headers fall back to `200 OK`,
  and directory listing (`autoindex`) is not supported.
- Script constants in `${...}` are supported only by directives documented as templates; nginx
  variables are not interpreted.
- `listen` is only valid in the `http` block.
- `server` blocks must define at least one `server_name`.
- `listen ... ssl` enables TLS; HTTP/2 is negotiated automatically and does not
  need a separate config switch.
- `listen ... ssl http3` additionally binds UDP on the same address and port,
  enables HTTP/3 ALPN, and advertises `Alt-Svc` on downstream HTTP/1.1 and
  HTTP/2 responses.
- `http3` and its `quic` alias require `ssl`.
- If any `http` listener uses `ssl`, every `server` must define both
  `certificate` and `certificate_key`.
- `server_name` uses exact match only.
- `location` uses `RoutePathMatcher` syntax and semantics (a bare pattern matches
  exactly; `:name`/`*` are matched as written), not nginx `location` precedence rules.
- Direct `proxy_pass` and upstream peers accept hostnames (resolved via DNS) or IP
  literals. The script `url` call option is the request path plus optional query, not a host.
- `proxy_buffering` accepts the nginx-compatible `on`/`off` forms and the lite-nginx
  `<buffer-size> <low-water>` extension. The default is `off`, unlike nginx.
- `client_max_body_size` uses nginx's directive name and inheritance model, but defaults to
  unlimited (`0`) rather than nginx's 1 MiB.
- A single global keepalive pool is shared across all upstreams and script targets; per-upstream
  `keepalive` sizing is not available (use `connection_pool { keepalive_size ...; }`).

Examples that are valid in V1:

```nginx
location /ready { ... }
location /api/:id { ... }
location /files/*tail { ... }
location /api/* { ... }
proxy_pass upstream://backend;
proxy_pass http://127.0.0.1:9001;
proxy_pass https://example.com;
rewrite_path "/v2/items/${$path.id}";
reuse_connection off;
proxy_set_header Host backend.internal;
static_file ./public "${$path.tail}" "${$path.tail}/index.html";
```

Examples that are not valid in V1:

```nginx
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_pass upstream://backend$request_uri;
proxy_pass http://example.com/api;
proxy_pass https://10.0.0.1:8443;   # https needs a hostname for SNI
rewrite_path relative/path;
static_file "/srv/${$path.tenant}" "${$path.file}";  # root directory must be static
static_file ./public;                                # missing file path candidate
location ~ ^/api/ { }
location @named { }
rewrite ^/a/(.*)$ /b/$1 last;
```

## Request Routing Semantics

- Requests are first matched by the selected `http`-level listener.
- Non-TLS listeners accept HTTP/1.1 only.
- TLS listeners terminate HTTPS and negotiate HTTP/1.1 or HTTP/2 automatically.
- TLS listeners configured with `http3` also accept HTTP/3 over QUIC on UDP.
- Within a listener, `server_name` is matched by exact hostname after stripping
  any `:port` suffix from `Host`.
- `location` matching uses only the URI path. Query strings are not part of the
  route key and are proxied upstream unchanged.
- A `location` pattern is compiled into a `RoutePathMatcher` route verbatim: a bare
  pattern like `/ready` matches exactly that path; `:name` captures one path segment;
  `*name`/`*` is a trailing wildcard. `/` matches only the root path; `/*` is the
  catch-all. Prefix matching requires an explicit `*` (e.g. `/api/*`) -- a bare pattern
  is not a prefix.
- When multiple routes overlap, matcher priority follows
  `static > :placeholder > *wildcard`.
- If no location matches, the request returns `404 Not Found`.

## Proxy Semantics

- The original downstream request method is forwarded unchanged.
- The original downstream request target is forwarded unchanged unless
  `rewrite_path` is configured. Rewriting replaces only the path and preserves
  the original query string byte-for-byte.
- Request bodies are streamed to upstream.
- Response bodies are streamed back to downstream.
- Hop-by-hop headers are filtered and never forwarded upstream or downstream.
- If `proxy_set_header` overrides a header, the configured literal value wins.
- `reuse_connection on` (the default) checks out and returns an upstream
  connection through the global pool. `off` opens a transient connection,
  sends `Connection: close`, and never inserts it into the pool.
- With `proxy_close_on_client_abort on`, an HTTP/1 transport abort/reset or an
  HTTP/2/HTTP/3 response-stream reset cancels proxy work and closes the checked-out
  upstream connection so it cannot return to the pool. The default is `off`.
- WebSocket requests need no extra directives: HTTP/1.1 Upgrade is forwarded as an
  upstream HTTP/1.1 Upgrade, while HTTP/2 and HTTP/3 Extended CONNECT are translated
  to an upstream HTTP/1.1 Upgrade. A successful upstream `101` becomes downstream
  `101` for HTTP/1.1 and `200` for HTTP/2 or HTTP/3 before bidirectional tunnelling starts.

Headers that must be filtered as hop-by-hop:

- `connection`
- `keep-alive`
- `proxy-connection`
- `transfer-encoding`
- `upgrade`
- `te`
- `trailer`

For a WebSocket handshake, `proxy_pass` synthesizes the required upstream
`Connection: Upgrade` and `Upgrade: websocket` fields after normal hop-by-hop filtering.
For Extended CONNECT it also generates the HTTP/1.1 WebSocket key, validates the
upstream `Sec-WebSocket-Accept`, and omits HTTP/1.1-only handshake fields from the
HTTP/2 or HTTP/3 response.

Default behavior in V1:

- If `Host` is not overridden with `proxy_set_header`, upstream `Host` uses the
  static target host from `proxy_pass`, or the named upstream's configured name
  for `proxy_pass upstream://<upstream_name>;`.
- No automatic variable-based forwarding headers are added.

## Error Mapping

- Upstream connect failure: `502 Bad Gateway`
- Upstream premature close: `502 Bad Gateway`
- Upstream connect timeout: `504 Gateway Timeout`
- Upstream read timeout: `504 Gateway Timeout`
- Upstream send timeout: `504 Gateway Timeout`
- No matching route: `404 Not Found`

## Runtime Notes

- The runtime config should be immutable after load.
- Config parsing and semantic validation must be separate from request handling.
- Listener configuration is centralized at the `http` level. One `Server` owns
  all TCP and HTTP/3 endpoints, with a handler and options for each listener.
- SIGINT and SIGTERM stop admission, await all in-flight requests, then release
  the runtime and worker loops. Shutdown has no forced timeout.
- Each worker event loop should own its local upstream client state.
- Upstream connection reuse should use the existing HTTP/1 keepalive pool model.
- Request handling should avoid allocation-heavy whole-body buffering on hot
  paths.

## Planned Directory Layout

```text
apps/lite_nginx/
  CMakeLists.txt
  README.md
  conf/
    lite_nginx.conf
  src/
    main.cpp
    app/
    config/
    runtime/
    proxy/
    static_file/
    upstream/
  tests/
```

## Layout

- `conf/lite_nginx.conf`: bundled sample config.
- `src/app/`: process entry and CLI/config loading flow.
- `src/config/`: lexer, parser, directive AST, semantic validation, file loader.
- `src/runtime/`: immutable compiled config, listener/server startup, route
  dispatch.
- `src/proxy/`: proxy request forwarding, response relay, header filtering, and
  error mapping.
- `src/static_file/`: async file I/O thread pool (`FileThreadPool`, `TpFile`),
  MIME resolution, and static file HTTP handler.
- `src/upstream/`: upstream registry, peer selection, and keepalive pool access.
- `tests/`: config/runtime/proxy/static-file tests.

## Module Responsibilities

- `app/`: process startup, signal handling, config loading, server lifecycle.
- `config/`: lexer, parser, directive AST, semantic validation.
- `runtime/`: immutable compiled config, server/location matching, and response writers.
- `proxy/`: request forwarding, response relay, header filtering, error mapping.
- `static_file/`: thread-pool async file open/read, root-directory containment,
  MIME mapping, conditional caching, byte-range serving, and chunked streaming.
- `upstream/`: upstream registry, peer selection, and connection pool access.

## Current Example

```nginx
worker_processes 1;

http {
    listen 8080;
    listen 8443 ssl http3;

    connection_pool {
        keepalive_size 32;
        keepalive_timeout 30s;
    }

    upstream backend {
        server 127.0.0.1:9001;
        server 127.0.0.1:9002;
    }

    server {
        server_name localhost;
        proxy_close_on_client_abort on;

        location /ready {
            proxy_pass http://127.0.0.1:9009;
            reuse_connection off;
        }

        location /api/:id {
            proxy_pass upstream://backend;
            rewrite_path "/v2/api/${$path.id}";
            proxy_set_header Host backend.internal;
        }

        location /files/*tail {
            proxy_pass upstream://backend;
            proxy_buffering off;
        }

        location /static/*tail {
            static_file ./public "${$path.tail}" "${$path.tail}/index.html";
            static_cache_control "public, max-age=300";
        }
    }
}
```
