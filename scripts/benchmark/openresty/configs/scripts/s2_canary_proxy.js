// Tier 4 S2: Conditional canary header rewrite + streaming upstream proxyPass.
directive backend = http "@benchmark_backend";

let route = "stable";
if ($header.x_canary == "1") {
    route = "canary";
}

return backend.proxyPass({
    path: "/bench/1k",
    headers: {
        "Host": "benchmark-backend",
        "X-Route": route
    },
    flush: true
});
