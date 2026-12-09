#pragma once

#include "config/units.hpp"
#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <vector>

namespace httpccache::net {

inline constexpr size_t kMaxResolvedAddrs = 32;

struct ResolvedAddr {
    sockaddr_storage addr{};
    socklen_t len{0};
};

// Returns true if `host` is a literal IPv4 or IPv6 address (brackets already stripped).
[[nodiscard]] bool is_numeric_ip(std::string_view host) noexcept;

// Semantic equality for IPv4/IPv6 ResolvedAddr (ignores sockaddr padding/flowinfo).
[[nodiscard]] bool resolved_addr_equal(const ResolvedAddr& a, const ResolvedAddr& b) noexcept;

// Formats the IP address portion of a ResolvedAddr (e.g., "10.0.0.1" or "::1").
[[nodiscard]] std::string format_resolved_ip(const ResolvedAddr& addr);

// Resolves all deduplicated A/AAAA addresses for `ep` (capped at kMaxResolvedAddrs, order preserved).
[[nodiscard]] Result<std::vector<ResolvedAddr>> resolve_endpoint_all(const config::EndpointAddr& ep);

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
