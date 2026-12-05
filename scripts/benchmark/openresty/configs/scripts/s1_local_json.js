// Tier 4 S1: Local JSON response from path capture + header.
let trace = $header.x_trace_id;
if (trace == null) {
    trace = "none";
}

resp.sendJson(200, {
    status: "ok",
    id: $path.id,
    trace: trace,
    method: $req.method,
    path: $req.path,
    gateway: "lite_nginx",
    padding: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
});
