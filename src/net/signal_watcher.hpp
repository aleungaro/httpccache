#pragma once

#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <optional>

namespace httpccache::net {

// Block SIGHUP, SIGTERM, SIGINT, SIGUSR1, SIGPIPE on the calling thread (must be called
// on main thread BEFORE spawning any worker/background threads so all threads inherit the mask).
void block_daemon_signals() noexcept;

class SignalWatcher {
public:
    [[nodiscard]] VoidResult init();
    [[nodiscard]] int fd() const noexcept { return sfd_.get(); }
    [[nodiscard]] std::optional<int> read_signal() noexcept;

private:
    UniqueFd sfd_;
};

} // namespace httpccache::net
