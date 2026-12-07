#pragma once

#include "config/config.hpp"
#include "upstream/health.hpp"
#include "upstream/router.hpp"
#include "util/error.hpp"

#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

namespace httpccache::proxy {

struct RuntimeSnapshot {
    std::shared_ptr<const config::Config> cfg;
    upstream::RouteTable routes;
    std::vector<upstream::ClusterInfo> clusters;
    std::unordered_set<std::string> active_endpoints;
};

[[nodiscard]] Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev = nullptr);

[[nodiscard]] std::vector<upstream::ProbeTarget> build_probe_targets(
    const RuntimeSnapshot& snap);

} // namespace httpccache::proxy
