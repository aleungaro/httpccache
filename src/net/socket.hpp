#pragma once

#include "config/units.hpp"
#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <cstdint>
#include <string>
#include <sys/socket.h>

namespace httpccache::net {

struct ResolvedAddr {
    sockaddr_storage addr{};
    socklen_t len{0};
};

[[nodiscard]] Result<ResolvedAddr> resolve_endpoint(const config::EndpointAddr& ep);

[[nodiscard]] Result<UniqueFd> create_listen_socket(const config::EndpointAddr& ep,
                                                    bool reuseport,
                                                    int backlog);

[[nodiscard]] uint16_t get_bound_port(int listen_fd) noexcept;

// Returns valid UniqueFd on accept, invalid UniqueFd on EAGAIN/EWOULDBLOCK,
// or Error on EMFILE/ENFILE/fatal error.
[[nodiscard]] Result<UniqueFd> accept_nonblocking(int listen_fd, std::string& peer_ip_out);

[[nodiscard]] Result<UniqueFd> connect_nonblocking(const ResolvedAddr& addr,
                                                   bool& connected_immediately);

// Returns 0 if non-blocking connect succeeded, otherwise positive errno.
[[nodiscard]] int check_connect_error(int fd) noexcept;

} // namespace httpccache::net
