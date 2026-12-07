#pragma once

#include "config/config.hpp"

#include <memory>
#include <string>
#include <vector>

namespace httpccache::config {

struct ConfigDiff {
    std::vector<std::string> live_changes;
    std::vector<std::string> restart_required;

    [[nodiscard]] bool has_live_changes() const noexcept { return !live_changes.empty(); }
    [[nodiscard]] bool has_restart_required() const noexcept { return !restart_required.empty(); }
};

struct ReloadPlan {
    std::shared_ptr<const Config> effective;
    ConfigDiff diff;
};

// Classify differences between an active Config and a newly parsed candidate Config.
[[nodiscard]] ConfigDiff diff_configs(const Config& active, const Config& candidate);

// Build and re-validate an effective hot-reload Config by applying all live-reloadable
// changes from `candidate` while preserving `active` values for restart-only fields.
[[nodiscard]] Result<ReloadPlan> merge_for_hot_reload(const Config& active, const Config& candidate);

} // namespace httpccache::config
