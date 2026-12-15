#ifndef FIBER_LITE_NGINX_STATIC_FILE_STATIC_FILE_HANDLER_H
#define FIBER_LITE_NGINX_STATIC_FILE_STATIC_FILE_HANDLER_H

#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/async/Task.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpResponseWriter.h>

#include "../logging/AccessLogger.h"
#include "../runtime/RuntimeConfig.h"
#include "FileThreadPool.h"
#include "TpFile.h"

namespace fiber::http_script {
class HttpScriptServices;
} // namespace fiber::http_script

namespace fiber::lite_nginx::static_file {

class StaticFileHandler {
public:
    StaticFileHandler(FileThreadPool *pool, std::vector<std::shared_ptr<const RootDirHandle>> roots) noexcept;

    fiber::async::Task<void> handle(fiber::http::HttpExchange &exchange, fiber::http::HttpResponseWriter response,
                                    const runtime::ListenerRuntime &listener, const runtime::LocationRuntime &location,
                                    const std::vector<std::pair<std::string_view, std::string_view>> &path_vars,
                                    fiber::http_script::HttpScriptServices *services,
                                    const logging::RequestLogContext &log_context) const;

private:
    FileThreadPool *pool_ = nullptr;
    std::vector<std::shared_ptr<const RootDirHandle>> roots_;
};

} // namespace fiber::lite_nginx::static_file

#endif // FIBER_LITE_NGINX_STATIC_FILE_STATIC_FILE_HANDLER_H
