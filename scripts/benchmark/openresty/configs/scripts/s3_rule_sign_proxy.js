// Tier 4 S3: 5-rule keyword inspection + SHA-256 request signing + streaming upstream proxyPass.
directive backend = http "@benchmark_backend";

let uri = $req.uri;
let ua = $header.user_agent;
if (ua == null) {
    ua = "";
}

if (strings.contains(uri, "../") ||
    strings.contains(uri, "<script") ||
    strings.contains(uri, "union select") ||
    strings.contains(ua, "sqlmap") ||
    strings.contains(ua, "nikto")) {
    resp.send(403, "Forbidden\n");
    return;
}

let trace = $header.x_trace_id;
if (trace == null) {
    trace = "none";
}
let sig = hash.sha256($req.method + ":" + uri + ":" + trace);

return backend.proxyPass({
    path: "/bench/1k",
    headers: {
        "Host": "benchmark-backend",
        "X-Request-Sign": sig
    },
    flush: true
});
