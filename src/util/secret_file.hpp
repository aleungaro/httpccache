#pragma once

#include "util/error.hpp"

#include <format>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace httpccache::util {

// Shared secret-file permission mask (admin auth tokens & TLS private keys):
// forbids world access (0007), group write/exec (0030), owner exec (0100), and
// special bits (setuid/setgid/sticky 07000).
// Permits 0400, 0600, 0440, 0640 (supporting Kubernetes fsGroup Secret mounts).
inline constexpr mode_t kForbiddenSecretFileModeMask = 07137u;

[[nodiscard]] inline VoidResult validate_secret_file_stat(const struct stat& st,
                                                          std::string_view label) {
    if (!S_ISREG(st.st_mode)) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} must be a regular file", label)));
    }
    const uid_t euid = ::geteuid();
    if (st.st_uid != euid && st.st_uid != 0) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} must be owned by current user (uid {}) or root (uid 0), got uid {}",
                        label, static_cast<unsigned>(euid), static_cast<unsigned>(st.st_uid))));
    }
    if ((st.st_mode & kForbiddenSecretFileModeMask) != 0u) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format(
                "{} has insecure permissions (0{:04o}); "
                "world access (0007), group write/exec (0030), owner exec (0100), and special "
                "bits (07000) are forbidden",
                label, static_cast<unsigned>(st.st_mode & 07777u))));
    }
    return {};
}

} // namespace httpccache::util
