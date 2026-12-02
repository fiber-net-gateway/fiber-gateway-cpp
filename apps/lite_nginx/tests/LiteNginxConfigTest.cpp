#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

#include "config/Config.h"
#include "config/ConfigLoader.h"
#include "config/Lexer.h"

namespace fs = std::filesystem;

namespace {

using fiber::lite_nginx::config::AccessLogKind;
using fiber::lite_nginx::config::ConfigLoader;
using fiber::lite_nginx::config::Lexer;
using fiber::lite_nginx::config::LogAppenderKind;
using fiber::lite_nginx::config::LoggingLevel;
using fiber::lite_nginx::config::PoolSteal;
using fiber::lite_nginx::config::ProxyPassKind;
using fiber::lite_nginx::config::TokenKind;

// RAII temp directory under the system temp dir; removed on destruction.
struct TempDir {
    fs::path path;
    explicit TempDir(std::string name) {
        path = fs::temp_directory_path() / std::move(name);
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir &) = delete;
    TempDir &operator=(const TempDir &) = delete;
};

// Saves the cwd on construction and restores it on destruction (best-effort), so a test
// that chdir's into a TempDir cannot leave subsequent tests in a deleted directory.
struct ScopedCwd {
    fs::path saved;
    ScopedCwd() : saved(fs::current_path()) {}
    ~ScopedCwd() {
        std::error_code ec;
        fs::current_path(saved, ec);
    }
    ScopedCwd(const ScopedCwd &) = delete;
    ScopedCwd &operator=(const ScopedCwd &) = delete;
};

void write_file(const fs::path &p, std::string_view content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << content;
    f.close();
    ASSERT_TRUE(f.good()) << "failed to write " << p;
}

TEST(LiteNginxConfigTest, LexerHandlesCommentsAndQuotedStrings) {
    Lexer lexer(R"(
        # comment
        proxy_set_header Host "backend internal";
    )",
                "inline.conf");

    auto tokens_result = lexer.tokenize();
    ASSERT_TRUE(tokens_result.has_value()) << tokens_result.error().message;
    const auto &tokens = *tokens_result;

    ASSERT_GE(tokens.size(), 5U);
    EXPECT_EQ(tokens[0].kind, TokenKind::Word);
    EXPECT_EQ(tokens[0].text, "proxy_set_header");
    EXPECT_EQ(tokens[1].text, "Host");
    EXPECT_EQ(tokens[2].kind, TokenKind::String);
    EXPECT_EQ(tokens[2].text, "backend internal");
    EXPECT_EQ(tokens[3].kind, TokenKind::Semicolon);
}

TEST(LiteNginxConfigTest, ParsesStructuredConfig) {
    auto config_result = ConfigLoader::load_from_string(R"(
        worker_processes 4;

        http {
            listen 8080;
            listen 8443 ssl http3;

            connection_pool {
                keepalive_size 32;
                keepalive_timeout 30s;
                steal auto;
                max_idle_total 2048;
                initial_group_capacity 32;
            }

            upstream backend {
                server 127.0.0.1:9001 weight=3;
                server https://baidu.com:443 weight=1;
                server http://127.0.0.1:9002;
                connect_timeout 2s;
            }

            server {
                server_name localhost api.local;
                certificate /tmp/localhost.crt;
                certificate_key /tmp/localhost.key;
                proxy_read_timeout 10s;
                proxy_set_header Host backend.internal;

                location /ready {
                    proxy_pass http://127.0.0.1:9009;
                    proxy_buffering off;
                }

                location /api/ {
                    proxy_pass upstream://backend;
                    proxy_set_header X-Forwarded-Proto http;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &config = *config_result;

    EXPECT_EQ(config.worker_processes, 4U);
    ASSERT_EQ(config.http.listens.size(), 2U);
    EXPECT_EQ(config.http.listens[0].port, 8080);
    EXPECT_FALSE(config.http.listens[0].tls);
    EXPECT_FALSE(config.http.listens[0].http3);
    EXPECT_EQ(config.http.listens[1].port, 8443);
    EXPECT_TRUE(config.http.listens[1].tls);
    EXPECT_TRUE(config.http.listens[1].http3);
    ASSERT_EQ(config.http.upstreams.size(), 1U);
    EXPECT_EQ(config.http.upstreams[0].name, "backend");
    ASSERT_EQ(config.http.upstreams[0].servers.size(), 3U);
    EXPECT_EQ(config.http.upstreams[0].servers[0].host, "127.0.0.1");
    EXPECT_EQ(config.http.upstreams[0].servers[0].port, 9001);
    EXPECT_EQ(config.http.upstreams[0].servers[0].weight, 3U);
    EXPECT_FALSE(config.http.upstreams[0].servers[0].tls);
    EXPECT_EQ(config.http.upstreams[0].servers[1].host, "baidu.com");
    EXPECT_EQ(config.http.upstreams[0].servers[1].port, 443U);
    EXPECT_EQ(config.http.upstreams[0].servers[1].weight, 1U);
    EXPECT_TRUE(config.http.upstreams[0].servers[1].tls);
    EXPECT_EQ(config.http.upstreams[0].servers[2].host, "127.0.0.1");
    EXPECT_EQ(config.http.upstreams[0].servers[2].port, 9002U);
    EXPECT_FALSE(config.http.upstreams[0].servers[2].tls);
    EXPECT_EQ(config.http.connection_pool.keepalive_size, 32U);
    EXPECT_EQ(config.http.connection_pool.keepalive_timeout, std::chrono::seconds(30));
    EXPECT_EQ(config.http.connection_pool.steal, PoolSteal::Auto);
    EXPECT_EQ(config.http.connection_pool.max_idle_total, 2048U);
    EXPECT_EQ(config.http.connection_pool.initial_group_capacity, 32U);
    EXPECT_EQ(config.http.upstreams[0].connect_timeout, std::chrono::seconds(2));

    ASSERT_EQ(config.http.servers.size(), 1U);
    const auto &server = config.http.servers[0];
    ASSERT_EQ(server.server_names.size(), 2U);
    EXPECT_EQ(server.server_names[0], "localhost");
    EXPECT_EQ(server.server_names[1], "api.local");
    EXPECT_EQ(server.certificate, "/tmp/localhost.crt");
    EXPECT_EQ(server.certificate_key, "/tmp/localhost.key");
    ASSERT_EQ(server.locations.size(), 2U);

    const auto &ready = server.locations[0];
    EXPECT_EQ(ready.pattern, "/ready");
    EXPECT_EQ(ready.proxy_pass.kind, ProxyPassKind::Direct);
    EXPECT_EQ(ready.proxy_pass.host, "127.0.0.1");
    EXPECT_EQ(ready.proxy_pass.port, 9009);
    EXPECT_FALSE(ready.proxy.buffering.enabled());
    EXPECT_EQ(ready.proxy.buffering.low_water, 0U);

    const auto &api = server.locations[1];
    EXPECT_EQ(api.proxy_pass.kind, ProxyPassKind::NamedUpstream);
    EXPECT_EQ(api.proxy_pass.upstream_name, "backend");
    ASSERT_EQ(api.proxy.set_headers.size(), 2U);
    EXPECT_EQ(api.proxy.set_headers[0].name, "Host");
    EXPECT_EQ(api.proxy.set_headers[1].name, "X-Forwarded-Proto");
    EXPECT_FALSE(api.proxy.buffering.enabled());
}

TEST(LiteNginxConfigTest, ParsesAndInheritsProxyBufferingSettings) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;

            server {
                server_name localhost;

                location /inherited {
                    proxy_pass http://127.0.0.1:9001;
                }

                location /disabled {
                    proxy_pass http://127.0.0.1:9001;
                    proxy_buffering off;
                }

                location /defaults {
                    proxy_pass http://127.0.0.1:9001;
                    proxy_buffering on;
                }

                proxy_buffering 128k 32k;
            }
        }
    )",
                                                        "proxy_buffering.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &locations = config_result->http.servers[0].locations;
    ASSERT_EQ(locations.size(), 3U);

    EXPECT_TRUE(locations[0].proxy.buffering.enabled());
    EXPECT_EQ(locations[0].proxy.buffering.buffer_size, 128U * 1024U);
    EXPECT_EQ(locations[0].proxy.buffering.low_water, 32U * 1024U);

    EXPECT_FALSE(locations[1].proxy.buffering.enabled());
    EXPECT_EQ(locations[1].proxy.buffering.low_water, 0U);

    EXPECT_TRUE(locations[2].proxy.buffering.enabled());
    EXPECT_EQ(locations[2].proxy.buffering.buffer_size, 64U * 1024U);
    EXPECT_EQ(locations[2].proxy.buffering.low_water, 48U * 1024U);
}

TEST(LiteNginxConfigTest, RejectsInvalidProxyBufferingSettings) {
    static constexpr std::string_view kDirectives[] = {
            "proxy_buffering;",         "proxy_buffering maybe;",
            "proxy_buffering 0 1k;",    "proxy_buffering 64k 0;",
            "proxy_buffering 32k 48k;", "proxy_buffering 64k;",
            "proxy_buffering 64x 48k;", "proxy_buffering on; proxy_buffering off;",
    };

    for (std::string_view directive: kDirectives) {
        std::string config_text = R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location / {
                        proxy_pass http://127.0.0.1:9001;
                        PROXY_BUFFERING_DIRECTIVE
                    }
                }
            }
        )";
        config_text.replace(config_text.find("PROXY_BUFFERING_DIRECTIVE"), sizeof("PROXY_BUFFERING_DIRECTIVE") - 1,
                            directive);

        auto config_result = ConfigLoader::load_from_string(config_text, "bad_proxy_buffering.conf");
        EXPECT_FALSE(config_result.has_value()) << directive;
    }
}

TEST(LiteNginxConfigTest, ParsesAndInheritsGzipSettingsIndependently) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            gzip on;
            gzip_types application/json text/plain;
            gzip_min_length 1k;
            gzip_comp_level 3;

            server {
                server_name localhost;
                gzip_comp_level 5;

                location /inherited {
                    script_file /tmp/inherited.js;
                }

                location /overridden {
                    script_file /tmp/overridden.js;
                    gzip off;
                    gzip_types *;
                    gzip_min_length 0;
                }
            }
        }
    )",
                                                        "gzip.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &http = config_result->http;
    EXPECT_TRUE(http.gzip.enabled);
    EXPECT_FALSE(http.gzip.any_type);
    ASSERT_EQ(http.gzip.types.size(), 3U);
    EXPECT_EQ(http.gzip.types[0], "text/html");
    EXPECT_EQ(http.gzip.types[1], "application/json");
    EXPECT_EQ(http.gzip.types[2], "text/plain");
    EXPECT_EQ(http.gzip.min_length, 1024U);
    EXPECT_EQ(http.gzip.compression_level, 3);

    const auto &server = http.servers[0];
    EXPECT_TRUE(server.gzip.enabled);
    EXPECT_EQ(server.gzip.min_length, 1024U);
    EXPECT_EQ(server.gzip.compression_level, 5);

    ASSERT_EQ(server.locations.size(), 2U);
    const auto &inherited = server.locations[0].gzip;
    EXPECT_TRUE(inherited.enabled);
    EXPECT_FALSE(inherited.any_type);
    EXPECT_EQ(inherited.types, http.gzip.types);
    EXPECT_EQ(inherited.min_length, 1024U);
    EXPECT_EQ(inherited.compression_level, 5);

    const auto &overridden = server.locations[1].gzip;
    EXPECT_FALSE(overridden.enabled);
    EXPECT_TRUE(overridden.any_type);
    EXPECT_EQ(overridden.min_length, 0U);
    EXPECT_EQ(overridden.compression_level, 5);
}

TEST(LiteNginxConfigTest, RejectsInvalidGzipSettings) {
    static constexpr std::string_view kDirectives[] = {
            "gzip;",
            "gzip maybe;",
            "gzip on; gzip off;",
            "gzip_types;",
            "gzip_types invalid;",
            "gzip_types text/*;",
            "gzip_types $dynamic;",
            "gzip_types text/plain; gzip_types application/json;",
            "gzip_min_length;",
            "gzip_min_length -1;",
            "gzip_comp_level 0;",
            "gzip_comp_level 10;",
            "gzip_comp_level two;",
            "gzip_comp_level 1 2;",
    };

    for (std::string_view directive: kDirectives) {
        std::string config_text = R"(
            http {
                listen 8080;
                GZIP_DIRECTIVE
                server {
                    server_name localhost;
                    location / {
                        script_file /tmp/test.js;
                    }
                }
            }
        )";
        config_text.replace(config_text.find("GZIP_DIRECTIVE"), sizeof("GZIP_DIRECTIVE") - 1, directive);

        auto config_result = ConfigLoader::load_from_string(config_text, "bad_gzip.conf");
        EXPECT_FALSE(config_result.has_value()) << directive;
    }
}

TEST(LiteNginxConfigTest, ParsesAndInheritsClientMaxBodySizeIndependentOfDirectiveOrder) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;

            server {
                server_name localhost;

                location /http-default {
                    proxy_pass http://127.0.0.1:9001;
                }

                location /disabled {
                    proxy_pass http://127.0.0.1:9001;
                    client_max_body_size 0;
                }

                client_max_body_size 2m;
            }

            server {
                server_name fallback.local;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                }
            }

            client_max_body_size 1m;
        }
    )",
                                                        "client_max_body_size.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    EXPECT_EQ(config_result->http.client_max_body_size, 1024U * 1024U);
    ASSERT_EQ(config_result->http.servers.size(), 2U);

    const auto &overridden = config_result->http.servers[0];
    EXPECT_EQ(overridden.client_max_body_size, 2U * 1024U * 1024U);
    ASSERT_EQ(overridden.locations.size(), 2U);
    EXPECT_EQ(overridden.locations[0].client_max_body_size, 2U * 1024U * 1024U);
    EXPECT_EQ(overridden.locations[1].client_max_body_size, 0U);

    const auto &inherited = config_result->http.servers[1];
    EXPECT_EQ(inherited.client_max_body_size, 1024U * 1024U);
    ASSERT_EQ(inherited.locations.size(), 1U);
    EXPECT_EQ(inherited.locations[0].client_max_body_size, 1024U * 1024U);
}

TEST(LiteNginxConfigTest, ClientMaxBodySizeDefaultsToUnlimited) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / { proxy_pass http://127.0.0.1:9001; }
            }
        }
    )",
                                                        "default_client_max_body_size.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    EXPECT_EQ(config_result->http.client_max_body_size, 0U);
    EXPECT_EQ(config_result->http.servers[0].client_max_body_size, 0U);
    EXPECT_EQ(config_result->http.servers[0].locations[0].client_max_body_size, 0U);
}

TEST(LiteNginxConfigTest, ScriptMaxHeapSizeInheritsAndOverrides) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            script_max_heap_size 1m;

            server {
                server_name localhost;
                script_max_heap_size 2m;

                location /inherits { proxy_pass http://127.0.0.1:9001; }
                location /unlimited {
                    proxy_pass http://127.0.0.1:9001;
                    script_max_heap_size 0;
                }
            }

            server {
                server_name fallback.local;
                location / { proxy_pass http://127.0.0.1:9001; }
            }
        }
    )",
                                                        "script_max_heap_size.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    EXPECT_EQ(config_result->http.script_max_heap_size, 1024U * 1024U);
    const auto &overridden = config_result->http.servers[0];
    EXPECT_EQ(overridden.script_max_heap_size, 2U * 1024U * 1024U);
    EXPECT_EQ(overridden.locations[0].script_max_heap_size, 2U * 1024U * 1024U);
    EXPECT_EQ(overridden.locations[1].script_max_heap_size, 0U);
    const auto &inherited = config_result->http.servers[1];
    EXPECT_EQ(inherited.script_max_heap_size, 1024U * 1024U);
    EXPECT_EQ(inherited.locations[0].script_max_heap_size, 1024U * 1024U);
}

TEST(LiteNginxConfigTest, ScriptMaxHeapSizeDefaultsTo64MiB) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / { proxy_pass http://127.0.0.1:9001; }
            }
        }
    )",
                                                        "default_script_max_heap_size.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    constexpr std::size_t kDefault = std::size_t{64} * 1024 * 1024;
    EXPECT_EQ(config_result->http.script_max_heap_size, kDefault);
    EXPECT_EQ(config_result->http.servers[0].script_max_heap_size, kDefault);
    EXPECT_EQ(config_result->http.servers[0].locations[0].script_max_heap_size, kDefault);
}

TEST(LiteNginxConfigTest, RejectsInvalidScriptMaxHeapSizeSettings) {
    static constexpr std::string_view kDirectives[] = {
            "script_max_heap_size;",
            "script_max_heap_size 1m 2m;",
            "script_max_heap_size lots;",
            "script_max_heap_size $size;",
            "script_max_heap_size 1m; script_max_heap_size 2m;",
    };
    for (std::string_view directive: kDirectives) {
        std::string text = "http { listen 8080; ";
        text.append(directive);
        text.append(" server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } } }");
        auto config_result = ConfigLoader::load_from_string(text, "bad_script_max_heap_size.conf");
        EXPECT_FALSE(config_result.has_value()) << directive;
    }
}

TEST(LiteNginxConfigTest, RejectsInvalidClientMaxBodySizeSettings) {
    static constexpr std::string_view kDirectives[] = {
            "client_max_body_size;",
            "client_max_body_size 1m 2m;",
            "client_max_body_size $body_limit;",
            "client_max_body_size invalid;",
            "client_max_body_size 1m; client_max_body_size 2m;",
    };

    for (std::string_view directive: kDirectives) {
        std::string config_text = R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location / {
                        proxy_pass http://127.0.0.1:9001;
                        CLIENT_MAX_BODY_SIZE_DIRECTIVE
                    }
                }
            }
        )";
        config_text.replace(config_text.find("CLIENT_MAX_BODY_SIZE_DIRECTIVE"),
                            sizeof("CLIENT_MAX_BODY_SIZE_DIRECTIVE") - 1, directive);

        auto config_result = ConfigLoader::load_from_string(config_text, "bad_client_max_body_size.conf");
        EXPECT_FALSE(config_result.has_value()) << directive;
    }
}

TEST(LiteNginxConfigTest, ParsesProxyTargetRewriteAndConnectionPolicies) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;

            upstream backend {
                server 127.0.0.1:9001;
            }

            server {
                server_name localhost;
                proxy_close_on_client_abort on;

                location /api/*tail {
                    proxy_pass https://example.com;
                    rewrite_path "/v2/${$path.tail}";
                    reuse_connection off;
                }

                location /named {
                    proxy_pass upstream://backend;
                    rewrite_path /health;
                    proxy_close_on_client_abort off;
                }
            }
        }
    )",
                                                        "proxy_options.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &config = *config_result;
    EXPECT_EQ(config.http.connection_pool.keepalive_size, 32U);

    ASSERT_EQ(config.http.servers.size(), 1U);
    const auto &server = config.http.servers[0];
    ASSERT_EQ(server.locations.size(), 2U);

    const auto &api = server.locations[0];
    EXPECT_EQ(api.proxy_pass.kind, ProxyPassKind::Direct);
    EXPECT_EQ(api.proxy_pass.host, "example.com");
    EXPECT_EQ(api.proxy_pass.port, 443U);
    EXPECT_TRUE(api.proxy_pass.tls);
    ASSERT_TRUE(api.rewrite_path.has_value());
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT_TRUE guard is opaque to the checker
    EXPECT_EQ(api.rewrite_path->source, "/v2/${$path.tail}");
    EXPECT_TRUE(api.rewrite_path->is_template);
    EXPECT_FALSE(api.reuse_connection);
    EXPECT_TRUE(api.proxy.close_on_client_abort);

    const auto &named = server.locations[1];
    EXPECT_EQ(named.proxy_pass.kind, ProxyPassKind::NamedUpstream);
    EXPECT_EQ(named.proxy_pass.upstream_name, "backend");
    ASSERT_TRUE(named.rewrite_path.has_value());
    EXPECT_EQ(named.rewrite_path->source, "/health");
    EXPECT_FALSE(named.rewrite_path->is_template);
    // NOLINTEND(bugprone-unchecked-optional-access)
    EXPECT_TRUE(named.reuse_connection);
    EXPECT_FALSE(named.proxy.close_on_client_abort);
}

TEST(LiteNginxConfigTest, RejectsProxyPassPathAndUnsupportedTargetForms) {
    static constexpr std::string_view kTargets[] = {
            "http://example.com/path", "https://example.com?query=1", "http://user@example.com",
            "upstream://backend/path", "ftp://example.com",           "http://[::1",
    };

    for (std::string_view target: kTargets) {
        std::string config_text = R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location / {
                        proxy_pass PROXY_TARGET;
                    }
                }
            }
        )";
        config_text.replace(config_text.find("PROXY_TARGET"), sizeof("PROXY_TARGET") - 1, target);

        auto config_result = ConfigLoader::load_from_string(config_text, "bad_proxy_target.conf");
        EXPECT_FALSE(config_result.has_value()) << target;
    }
}

TEST(LiteNginxConfigTest, RejectsInvalidRewriteAndReuseDirectives) {
    static constexpr std::string_view kDirectives[] = {
            "rewrite_path relative;",
            "rewrite_path \"/rewritten?query=1\";",
            "reuse_connection maybe;",
            "rewrite_path /first; rewrite_path /second;",
            "reuse_connection on; reuse_connection off;",
    };

    for (std::string_view directive: kDirectives) {
        std::string config_text = R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location / {
                        proxy_pass http://127.0.0.1:9001;
                        LOCATION_DIRECTIVE
                    }
                }
            }
        )";
        config_text.replace(config_text.find("LOCATION_DIRECTIVE"), sizeof("LOCATION_DIRECTIVE") - 1, directive);

        auto config_result = ConfigLoader::load_from_string(config_text, "bad_location_directive.conf");
        EXPECT_FALSE(config_result.has_value()) << directive;
    }
}

TEST(LiteNginxConfigTest, RejectsProxyOnlyDirectivesInScriptLocation) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / {
                    script_file /tmp/handler.js;
                    rewrite_path /rewritten;
                }
            }
        }
    )",
                                                        "script_rewrite.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("rewrite_path"), std::string::npos);
}

TEST(LiteNginxConfigTest, RejectsVariableInHeaderName) {
    // The header NAME must be static; a $ in the name is rejected.
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                    proxy_set_header $host value;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("name must not contain variables"), std::string::npos);
}

TEST(LiteNginxConfigTest, BareDollarValueIsLiteral) {
    // A bare $ without ${ is a literal value (no interpolation), not a template.
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                    proxy_set_header Host $host;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &loc = config_result->http.servers[0].locations[0];
    ASSERT_EQ(loc.proxy.set_headers.size(), 1U);
    EXPECT_EQ(loc.proxy.set_headers[0].name, "Host");
    EXPECT_EQ(loc.proxy.set_headers[0].value, "$host");
    EXPECT_FALSE(loc.proxy.set_headers[0].is_template);
}

TEST(LiteNginxConfigTest, TemplateHeaderValue) {
    // A value containing ${...} is parsed as a template (compiled at runtime-build, evaluated
    // per request).
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                    proxy_set_header X-Original-Host "${$header.host}";
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &loc = config_result->http.servers[0].locations[0];
    ASSERT_EQ(loc.proxy.set_headers.size(), 1U);
    EXPECT_EQ(loc.proxy.set_headers[0].name, "X-Original-Host");
    EXPECT_EQ(loc.proxy.set_headers[0].value, "${$header.host}");
    EXPECT_TRUE(loc.proxy.set_headers[0].is_template);
}

TEST(LiteNginxConfigTest, ParsesConnectionPoolSteal) {
    auto load = [](std::string_view steal_value) {
        std::string conf = R"(
            http {
                listen 8080;
                connection_pool {
                    keepalive_size 8;
                    keepalive_timeout 10s;
                    steal )";
        conf += steal_value;
        conf += R"(;
                }
                server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
            }
        )";
        return ConfigLoader::load_from_string(conf, "steal.conf");
    };

    {
        auto config = load("auto");
        ASSERT_TRUE(config.has_value()) << config.error().message;
        EXPECT_EQ(config->http.connection_pool.steal, PoolSteal::Auto);
    }
    {
        auto config = load("on");
        ASSERT_TRUE(config.has_value()) << config.error().message;
        EXPECT_EQ(config->http.connection_pool.steal, PoolSteal::On);
    }
    {
        auto config = load("off");
        ASSERT_TRUE(config.has_value()) << config.error().message;
        EXPECT_EQ(config->http.connection_pool.steal, PoolSteal::Off);
    }
    {
        auto config = load("maybe");
        EXPECT_FALSE(config.has_value());
        EXPECT_NE(config.error().message.find("steal"), std::string::npos);
    }
}

TEST(LiteNginxConfigTest, ParsesConnectionPoolSizingDirectives) {
    {
        auto config_result = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                connection_pool {
                    keepalive_size 8;
                    keepalive_timeout 10s;
                    max_idle_total 512;
                    initial_group_capacity 64;
                }
                server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
            }
        )",
                                                            "sizing.conf");
        ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
        EXPECT_EQ(config_result->http.connection_pool.max_idle_total, 512U);
        EXPECT_EQ(config_result->http.connection_pool.initial_group_capacity, 64U);
    }
    {
        // Omitted => 0, the "derive / use built-in default" sentinel consumed by make_pool_options.
        auto config_result = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                connection_pool {
                    keepalive_size 8;
                    keepalive_timeout 10s;
                }
                server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
            }
        )",
                                                            "sizing_default.conf");
        ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
        EXPECT_EQ(config_result->http.connection_pool.max_idle_total, 0U);
        EXPECT_EQ(config_result->http.connection_pool.initial_group_capacity, 0U);
    }
    {
        auto config_result = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                connection_pool {
                    keepalive_size 8;
                    max_idle_total not-a-number;
                }
                server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
            }
        )",
                                                            "sizing_bad.conf");
        ASSERT_FALSE(config_result.has_value());
        EXPECT_NE(config_result.error().message.find("max_idle_total"), std::string::npos);
    }
}

TEST(LiteNginxConfigTest, ParsesUpstreamServerSchemePrefix) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            upstream mixed {
                server 127.0.0.1:9001 weight=2;
                server https://example.com:443 weight=1;
                server http://127.0.0.1:9002;
            }
            server { server_name localhost; location / { proxy_pass upstream://mixed; } }
        }
    )",
                                                        "scheme.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    ASSERT_EQ(config_result->http.upstreams.size(), 1U);
    ASSERT_EQ(config_result->http.upstreams[0].servers.size(), 3U);

    EXPECT_FALSE(config_result->http.upstreams[0].servers[0].tls);
    EXPECT_EQ(config_result->http.upstreams[0].servers[0].host, "127.0.0.1");

    EXPECT_TRUE(config_result->http.upstreams[0].servers[1].tls);
    EXPECT_EQ(config_result->http.upstreams[0].servers[1].host, "example.com");
    EXPECT_EQ(config_result->http.upstreams[0].servers[1].port, 443U);

    EXPECT_FALSE(config_result->http.upstreams[0].servers[2].tls);
    EXPECT_EQ(config_result->http.upstreams[0].servers[2].host, "127.0.0.1");
    EXPECT_EQ(config_result->http.upstreams[0].servers[2].port, 9002U);
}

TEST(LiteNginxConfigTest, RejectsUnsupportedDirective) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                rewrite ^/a/(.*)$ /b/$1 last;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("unsupported directive"), std::string::npos);
}

TEST(LiteNginxConfigTest, RejectsInvalidConnectionPoolSize) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            connection_pool {
                keepalive_size not-a-number;
            }
            upstream backend {
                server 127.0.0.1:9001;
            }
            server {
                server_name localhost;
                location / {
                    proxy_pass upstream://backend;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("keepalive_size"), std::string::npos);
}

TEST(LiteNginxConfigTest, RejectsUnknownNamedUpstream) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / {
                    proxy_pass upstream://missing_backend;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("unknown upstream"), std::string::npos);
}

TEST(LiteNginxConfigTest, RejectsSslListenWithoutCertificates) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8443 ssl;
            server {
                server_name localhost;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("certificate and certificate_key"), std::string::npos);
}

TEST(LiteNginxConfigTest, RejectsHttp3ListenWithoutSsl) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8443 http3;
            server {
                server_name localhost;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("http3 requires ssl"), std::string::npos);
}

TEST(LiteNginxConfigTest, AcceptsQuicListenAlias) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8443 ssl quic;
            server {
                server_name localhost;
                certificate /tmp/localhost.crt;
                certificate_key /tmp/localhost.key;
                location / {
                    proxy_pass http://127.0.0.1:9001;
                }
            }
        }
    )",
                                                        "inline.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    ASSERT_EQ(config_result->http.listens.size(), 1U);
    EXPECT_TRUE(config_result->http.listens[0].tls);
    EXPECT_TRUE(config_result->http.listens[0].http3);
}

// ---- File-path resolution (absolute or relative-to-containing-config-file) ----

// A relative script_file resolves against the directory of the file that contains the
// directive (the source_name), never the process pwd. Source_name here is an absolute
// path with a directory, so the result is absolute.
TEST(LiteNginxConfigTest, RelativeScriptFileResolvesAgainstConfigDir) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / { script_file sub/x.js; }
            }
        }
    )",
                                                        "/etc/nginx/main.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    EXPECT_EQ(config_result->http.servers[0].locations[0].script_file, "/etc/nginx/sub/x.js");
}

// An absolute script_file passes through unchanged.
TEST(LiteNginxConfigTest, AbsoluteScriptFilePassesThrough) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server {
                server_name localhost;
                location / { script_file /abs/x.js; }
            }
        }
    )",
                                                        "/etc/nginx/main.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    EXPECT_EQ(config_result->http.servers[0].locations[0].script_file, "/abs/x.js");
}

// Relative certificate / certificate_key resolve against the config directory too.
TEST(LiteNginxConfigTest, RelativeCertificateResolvesAgainstConfigDir) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8443 ssl;
            server {
                server_name localhost;
                certificate certs/a.crt;
                certificate_key certs/a.key;
                location / { proxy_pass http://127.0.0.1:9001; }
            }
        }
    )",
                                                        "/etc/nginx/main.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &server = config_result->http.servers[0];
    EXPECT_EQ(server.certificate, "/etc/nginx/certs/a.crt");
    EXPECT_EQ(server.certificate_key, "/etc/nginx/certs/a.key");
}

// When source_name has no directory (a bare name, e.g. inline test configs), a relative
// path stays as-is -- preserving the historical pwd-relative behavior for those callers.
TEST(LiteNginxConfigTest, BareSourceNameKeepsRelativeScriptFile) {
    auto config_result = ConfigLoader::load_from_string(R"(
        http {
            listen 8080;
            server { server_name localhost; location / { script_file sub/x.js; } }
        }
    )",
                                                        "inline.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    EXPECT_EQ(config_result->http.servers[0].locations[0].script_file, "sub/x.js");
}

// load_from_file anchors the entry path to its absolute, symlink-resolved location, so a
// relative `--config` argument still makes downstream paths resolve against the config's
// real directory rather than the process pwd.
TEST(LiteNginxConfigTest, LoadFromFileAnchorsRelativeConfigPath) {
    TempDir dir("lite_nginx_rel_entry");
    write_file(dir.path / "scripts" / "x.js", "resp.sendJson(200, {ok: true});");
    write_file(dir.path / "main.conf", R"(
worker_processes 1;
http {
    listen 127.0.0.1:8080;
    server { server_name localhost; location /* { script_file scripts/x.js; } }
}
)");

    // Load the config by a path relative to a cwd inside the temp dir, so the entry path
    // itself is pwd-relative; the resolved script_file must still be absolute and anchored
    // to the config file's directory.
    ScopedCwd cwd_guard;
    std::error_code chdir_ec;
    fs::current_path(dir.path, chdir_ec);
    ASSERT_FALSE(chdir_ec) << chdir_ec.message();
    auto config_result = ConfigLoader::load_from_file("main.conf");

    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    const auto &script_file = config_result->http.servers[0].locations[0].script_file;
    EXPECT_FALSE(script_file.empty());
    EXPECT_EQ(script_file.front(), '/') << script_file;
    EXPECT_NE(script_file.find("scripts/x.js"), std::string::npos) << script_file;
}

// ---- include directive ----

TEST(LiteNginxConfigTest, IncludeSplicesUpstreamFromAnotherFile) {
    TempDir dir("lite_nginx_inc_upstream");
    write_file(dir.path / "upstreams.conf", R"(
        upstream backend {
            server 127.0.0.1:9001;
        }
    )");
    write_file(dir.path / "main.conf", R"(
worker_processes 1;
http {
    listen 8080;
    include upstreams.conf;
    server { server_name localhost; location / { proxy_pass upstream://backend; } }
}
)");

    auto config_result = ConfigLoader::load_from_file((dir.path / "main.conf").string());
    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    ASSERT_EQ(config_result->http.upstreams.size(), 1U);
    EXPECT_EQ(config_result->http.upstreams[0].name, "backend");
}

TEST(LiteNginxConfigTest, IncludeResolvesRelativeToIncludingFile) {
    TempDir dir("lite_nginx_inc_rel");
    // main.conf in dir/ includes "sub/inner.conf"; inner.conf lives in dir/sub/.
    write_file(dir.path / "sub" / "inner.conf", R"(
        upstream inner { server 127.0.0.1:9002; }
    )");
    write_file(dir.path / "main.conf", R"(
http {
    listen 8080;
    include sub/inner.conf;
    server { server_name localhost; location / { proxy_pass upstream://inner; } }
}
)");

    auto config_result = ConfigLoader::load_from_file((dir.path / "main.conf").string());
    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    ASSERT_EQ(config_result->http.upstreams.size(), 1U);
    EXPECT_EQ(config_result->http.upstreams[0].name, "inner");
}

TEST(LiteNginxConfigTest, NestedIncludeResolvesRelativeToIncluder) {
    TempDir dir("lite_nginx_inc_nested");
    // a.conf includes b/b.conf; b/b.conf includes c/c.conf relative to b/.
    write_file(dir.path / "b" / "b.conf", "include c/c.conf;\n");
    write_file(dir.path / "b" / "c" / "c.conf", R"(
        upstream deep { server 127.0.0.1:9003; }
    )");
    write_file(dir.path / "a.conf", R"(
http {
    listen 8080;
    include b/b.conf;
    server { server_name localhost; location / { proxy_pass upstream://deep; } }
}
)");

    auto config_result = ConfigLoader::load_from_file((dir.path / "a.conf").string());
    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    ASSERT_EQ(config_result->http.upstreams.size(), 1U);
    EXPECT_EQ(config_result->http.upstreams[0].name, "deep");
}

TEST(LiteNginxConfigTest, IncludeInsideServerBlockSplicesLocation) {
    TempDir dir("lite_nginx_inc_block");
    write_file(dir.path / "locs.conf", "location /ready { proxy_pass http://127.0.0.1:9001; }\n");
    write_file(dir.path / "main.conf", R"(
http {
    listen 8080;
    server {
        server_name localhost;
        include locs.conf;
    }
}
)");

    auto config_result = ConfigLoader::load_from_file((dir.path / "main.conf").string());
    ASSERT_TRUE(config_result.has_value()) << config_result.error().message;
    ASSERT_EQ(config_result->http.servers[0].locations.size(), 1U);
    EXPECT_EQ(config_result->http.servers[0].locations[0].pattern, "/ready");
}

TEST(LiteNginxConfigTest, IncludeCycleDetected) {
    TempDir dir("lite_nginx_inc_cycle");
    write_file(dir.path / "a.conf", "include b.conf;\n");
    write_file(dir.path / "b.conf", "include a.conf;\n");

    auto config_result = ConfigLoader::load_from_file((dir.path / "a.conf").string());
    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("include cycle"), std::string::npos);
}

TEST(LiteNginxConfigTest, MissingIncludeFileErrors) {
    TempDir dir("lite_nginx_inc_missing");
    write_file(dir.path / "main.conf", R"(
http {
    listen 8080;
    include does_not_exist.conf;
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)");

    auto config_result = ConfigLoader::load_from_file((dir.path / "main.conf").string());
    ASSERT_FALSE(config_result.has_value());
    EXPECT_NE(config_result.error().message.find("include file not found"), std::string::npos);
    // The error location is the missing included file path.
    EXPECT_NE(config_result.error().location.source_name.find("does_not_exist.conf"), std::string::npos);
}

TEST(LiteNginxConfigTest, ParsesLoggingAndAccessLogInheritanceInputs) {
    TempDir dir("lite_nginx_logging_config");
    const fs::path config_path = dir.path / "lite_nginx.conf";
    write_file(config_path, R"(
logging {
    appender access_file {
        type file;
        path logs/access.log;
        mode 0640;
        buffer_size 64k;
        flush_interval 200ms;
        rotate_size 128k;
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
        verbosity 2;
        appender stderr;
    }
}
http {
    listen 8080;
    access_log lite_nginx.access "http ${$req.method}";
    server {
        server_name localhost;
        access_log off;
        location /health {
            access_log location.access "location ${$req.path}";
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)");

    auto config = ConfigLoader::load_from_file(config_path.string());
    ASSERT_TRUE(config.has_value()) << config.error().message;
    ASSERT_TRUE(config->logging.configured);
    ASSERT_EQ(config->logging.appenders.size(), 2U);
    const auto &access = config->logging.appenders[0];
    EXPECT_EQ(access.name, "access_file");
    EXPECT_EQ(access.kind, LogAppenderKind::File);
    EXPECT_EQ(access.path, (dir.path / "logs/access.log").lexically_normal().string());
    EXPECT_EQ(access.file_mode, 0640U);
    EXPECT_EQ(access.buffer_size, 64U * 1024U);
    EXPECT_EQ(access.flush_interval, std::chrono::milliseconds(200));
    ASSERT_TRUE(access.rotation.has_value());
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT_TRUE guard is opaque to the checker
    EXPECT_EQ(access.rotation->max_file_size, 128U * 1024U);
    EXPECT_EQ(access.rotation->archive_name, "{base}.{utc}.{seq}");
    EXPECT_EQ(access.rotation->max_archives, 14U);
    EXPECT_EQ(access.min_level, LoggingLevel::Info);
    EXPECT_EQ(access.max_level, LoggingLevel::Info);
    ASSERT_EQ(config->logging.loggers.size(), 1U);
    EXPECT_FALSE(config->logging.loggers[0].additive);
    EXPECT_EQ(config->logging.root.verbosity, 2U);
    ASSERT_TRUE(config->http.access_log.has_value());
    EXPECT_EQ(config->http.access_log->kind, AccessLogKind::Template);
    EXPECT_EQ(config->http.access_log->logger_name, "lite_nginx.access");
    EXPECT_EQ(config->http.access_log->message_template, "http ${$req.method}");
    ASSERT_TRUE(config->http.servers[0].access_log.has_value());
    EXPECT_EQ(config->http.servers[0].access_log->kind, AccessLogKind::Off);
    ASSERT_TRUE(config->http.servers[0].locations[0].access_log.has_value());
    EXPECT_EQ(config->http.servers[0].locations[0].access_log->kind, AccessLogKind::Template);
    EXPECT_EQ(config->http.servers[0].locations[0].access_log->logger_name, "location.access");
    // NOLINTEND(bugprone-unchecked-optional-access)
}

TEST(LiteNginxConfigTest, RejectsInvalidAccessLogShapeAndLoggerName) {
    auto old_on = ConfigLoader::load_from_string(R"(
http {
    listen 8080;
    access_log on;
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)",
                                                 "old_access_log.conf");
    ASSERT_FALSE(old_on.has_value());
    EXPECT_NE(old_on.error().message.find("expects '<logger-name> <message-template>' or 'off'"), std::string::npos);

    auto invalid_name = ConfigLoader::load_from_string(R"(
http {
    listen 8080;
    access_log bad..name "message";
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)",
                                                       "invalid_access_logger.conf");
    ASSERT_FALSE(invalid_name.has_value());
    EXPECT_NE(invalid_name.error().message.find("logger name is invalid"), std::string::npos);
}

TEST(LiteNginxConfigTest, RejectsInvalidLoggingConfiguration) {
    auto unknown_appender = ConfigLoader::load_from_string(R"(
logging {
    logger lite_nginx.access { appender missing; additive off; }
    root_logger { level info; }
}
http {
    listen 8080;
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)",
                                                           "bad_logging.conf");
    ASSERT_FALSE(unknown_appender.has_value());
    EXPECT_NE(unknown_appender.error().message.find("unknown appender"), std::string::npos);

    auto invalid_buffer = ConfigLoader::load_from_string(R"(
logging {
    appender file { type file; path access.log; buffer_size 4k; }
    root_logger { appender file; }
}
http {
    listen 8080;
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)",
                                                         "bad_buffer.conf");
    ASSERT_FALSE(invalid_buffer.has_value());
    EXPECT_NE(invalid_buffer.error().message.find("buffer_size and flush_interval"), std::string::npos);

    auto incomplete_rotation = ConfigLoader::load_from_string(R"(
logging {
    appender file { type file; path access.log; rotate_size 128k; }
    root_logger { appender file; }
}
http {
    listen 8080;
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)",
                                                              "bad_rotation.conf");
    ASSERT_FALSE(incomplete_rotation.has_value());
    EXPECT_NE(incomplete_rotation.error().message.find("must be configured together"), std::string::npos);

    auto invalid_archive_name = ConfigLoader::load_from_string(R"(
logging {
    appender file {
        type file;
        path access.log;
        rotate_size 128k;
        archive_name "../{base}.{seq}";
        rotate_keep 4;
    }
    root_logger { appender file; }
}
http {
    listen 8080;
    server { server_name localhost; location / { proxy_pass http://127.0.0.1:9001; } }
}
)",
                                                               "bad_archive_name.conf");
    ASSERT_FALSE(invalid_archive_name.has_value());
    EXPECT_NE(invalid_archive_name.error().message.find("archive_name"), std::string::npos);
}

TEST(LiteNginxConfigTest, ParsesAndValidatesQuicQlogDirectives) {
    auto valid = ConfigLoader::load_from_string(R"(
http {
    listen 8443 ssl http3;
    quic_qlog_dir logs/qlog;
    quic_qlog_sample_rate 10;

    server {
        server_name localhost;
        certificate /tmp/localhost.crt;
        certificate_key /tmp/localhost.key;

        location / {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)",
                                                "/etc/lite_nginx/conf/nginx.conf");
    ASSERT_TRUE(valid.has_value()) << valid.error().message;
    EXPECT_EQ(valid->http.quic_qlog_dir, "/etc/lite_nginx/conf/logs/qlog");
    EXPECT_EQ(valid->http.quic_qlog_sample_rate, 10U);

    auto disabled_rate = ConfigLoader::load_from_string(R"(
http {
    listen 8080;
    quic_qlog_dir /tmp/qlog;
    quic_qlog_sample_rate 0;

    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)",
                                                        "qlog_disabled.conf");
    ASSERT_TRUE(disabled_rate.has_value()) << disabled_rate.error().message;
    EXPECT_EQ(disabled_rate->http.quic_qlog_dir, "/tmp/qlog");
    EXPECT_EQ(disabled_rate->http.quic_qlog_sample_rate, 0U);

    auto bad_rate = ConfigLoader::load_from_string(R"(
http {
    listen 8080;
    quic_qlog_sample_rate not_a_number;

    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)",
                                                   "bad_qlog_rate.conf");
    ASSERT_FALSE(bad_rate.has_value());
    EXPECT_NE(bad_rate.error().message.find("quic_qlog_sample_rate"), std::string::npos);

    auto duplicate_dir = ConfigLoader::load_from_string(R"(
http {
    listen 8080;
    quic_qlog_dir /tmp/qlog1;
    quic_qlog_dir /tmp/qlog2;

    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)",
                                                        "dup_qlog_dir.conf");
    ASSERT_FALSE(duplicate_dir.has_value());
    EXPECT_NE(duplicate_dir.error().message.find("must not be repeated"), std::string::npos);
}

} // namespace
