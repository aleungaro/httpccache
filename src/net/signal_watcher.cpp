#include "net/signal_watcher.hpp"

#include <cerrno>
#include <csignal>
#include <sys/signalfd.h>
#include <unistd.h>

namespace httpccache::net {

namespace {

sigset_t make_daemon_sigset() noexcept {
    sigset_t mask{};
    sigemptyset(&mask);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGUSR1);
    sigaddset(&mask, SIGPIPE);
    return mask;
}

} // namespace

void block_daemon_signals() noexcept {
    const sigset_t mask = make_daemon_sigset();
    (void)::pthread_sigmask(SIG_BLOCK, &mask, nullptr);
}

VoidResult SignalWatcher::init() {
    sigset_t mask = make_daemon_sigset();
    sigdelset(&mask, SIGPIPE); // Ignore SIGPIPE; only read control signals via signalfd
    const int fd = ::signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(Error::from_errno(errno, "signalfd()"));
    }
    sfd_.reset(fd);
    return {};
}

std::optional<int> SignalWatcher::read_signal() noexcept {
    if (!sfd_.valid()) return std::nullopt;
    struct signalfd_siginfo info{};
    const ssize_t n = ::read(sfd_.get(), &info, sizeof(info));
    if (n == static_cast<ssize_t>(sizeof(info))) {
        return static_cast<int>(info.ssi_signo);
    }
    return std::nullopt;
}

} // namespace httpccache::net
