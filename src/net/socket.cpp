#include "net/socket.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <format>
#include <netdb.h>
#include <netinet/tcp.h>

namespace httpccache::net {

bool is_numeric_ip(std::string_view host) noexcept {
    if (host.empty() || host.size() >= INET6_ADDRSTRLEN) {
        return false;
    }
    char buf[INET6_ADDRSTRLEN]{};
    std::memcpy(buf, host.data(), host.size());
    buf[host.size()] = '\0';

    struct in_addr v4{};
    if (::inet_pton(AF_INET, buf, &v4) == 1) {
        return true;
    }
    struct in6_addr v6{};
    return ::inet_pton(AF_INET6, buf, &v6) == 1;
}

bool resolved_addr_equal(const ResolvedAddr& a, const ResolvedAddr& b) noexcept {
    if (a.addr.ss_family != b.addr.ss_family) {
        return false;
    }
    if (a.addr.ss_family == AF_INET) {
        if (a.len < sizeof(sockaddr_in) || b.len < sizeof(sockaddr_in)) {
            return a.len == b.len && std::memcmp(&a.addr, &b.addr, a.len) == 0;
        }
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&a.addr);
        const auto* sb = reinterpret_cast<const sockaddr_in*>(&b.addr);
        return sa->sin_port == sb->sin_port && sa->sin_addr.s_addr == sb->sin_addr.s_addr;
    }
    if (a.addr.ss_family == AF_INET6) {
        if (a.len < sizeof(sockaddr_in6) || b.len < sizeof(sockaddr_in6)) {
            return a.len == b.len && std::memcmp(&a.addr, &b.addr, a.len) == 0;
        }
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(&a.addr);
        const auto* sb6 = reinterpret_cast<const sockaddr_in6*>(&b.addr);
        return sa6->sin6_port == sb6->sin6_port &&
               sa6->sin6_scope_id == sb6->sin6_scope_id &&
               std::memcmp(&sa6->sin6_addr, &sb6->sin6_addr, sizeof(in6_addr)) == 0;
    }
    return a.len == b.len && std::memcmp(&a.addr, &b.addr, a.len) == 0;
}

std::string format_resolved_ip(const ResolvedAddr& addr) {
    char ip_buf[INET6_ADDRSTRLEN]{};
    if (addr.addr.ss_family == AF_INET && addr.len >= sizeof(sockaddr_in)) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&addr.addr);
        if (::inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) {
            return std::string(ip_buf);
        }
    } else if (addr.addr.ss_family == AF_INET6 && addr.len >= sizeof(sockaddr_in6)) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr.addr);
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, ip_buf, sizeof(ip_buf))) {
            return std::string(ip_buf);
        }
    }
    return {};
}

Result<std::vector<ResolvedAddr>> resolve_endpoint_all(const config::EndpointAddr& ep) {
    // GAP-LOW-16: Numeric IPv4/IPv6 fast path bypasses AI_ADDRCONFIG failure on loopback-only hosts.
    {
        struct in_addr v4{};
        if (::inet_pton(AF_INET, ep.host.c_str(), &v4) == 1) {
            ResolvedAddr out{};
            auto* sin = reinterpret_cast<sockaddr_in*>(&out.addr);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(ep.port);
            sin->sin_addr = v4;
            out.len = sizeof(sockaddr_in);
            return std::vector<ResolvedAddr>{out};
        }
        struct in6_addr v6{};
        if (::inet_pton(AF_INET6, ep.host.c_str(), &v6) == 1) {
            ResolvedAddr out{};
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out.addr);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(ep.port);
            sin6->sin6_addr = v6;
            out.len = sizeof(sockaddr_in6);
            return std::vector<ResolvedAddr>{out};
        }
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG;

    const std::string port_str = std::to_string(ep.port);
    struct addrinfo* res = nullptr;
    int gai = ::getaddrinfo(ep.host.c_str(), port_str.c_str(), &hints, &res);
    // #61 HIGH-01: Only retry without AI_ADDRCONFIG when address-family filtering caused
    // EAI_NONAME/EAI_ADDRFAMILY/EAI_NODATA — NEVER retry on EAI_AGAIN (avoids doubling 30s hangs).
    const bool retry_without_addrconfig =
        (gai == EAI_NONAME)
#ifdef EAI_ADDRFAMILY
        || (gai == EAI_ADDRFAMILY)
#endif
#ifdef EAI_NODATA
        || (gai == EAI_NODATA)
#endif
        ;
    if (retry_without_addrconfig) {
        if (res) {
            ::freeaddrinfo(res);
            res = nullptr;
        }
        hints.ai_flags = 0;
        gai = ::getaddrinfo(ep.host.c_str(), port_str.c_str(), &hints, &res);
    }
    if (gai != 0 || !res) {
        return std::unexpected(Error::make(
            ErrorCode::IoError,
            std::format("resolve '{}': {}", ep.to_string(), ::gai_strerror(gai))));
    }

    std::vector<ResolvedAddr> addrs;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (!p->ai_addr || p->ai_addrlen > sizeof(sockaddr_storage)) {
            continue;
        }
        if (p->ai_family != AF_INET && p->ai_family != AF_INET6) {
            continue;
        }
        ResolvedAddr ra{};
        std::memcpy(&ra.addr, p->ai_addr, p->ai_addrlen);
        ra.len = p->ai_addrlen;

        bool duplicate = false;
        for (const auto& existing : addrs) {
            if (resolved_addr_equal(existing, ra)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            addrs.push_back(ra);
            if (addrs.size() >= kMaxResolvedAddrs) {
                break;
            }
        }
    }
    ::freeaddrinfo(res);

    if (addrs.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::IoError,
            std::format("resolve '{}': no supported IPv4/IPv6 addresses", ep.to_string())));
    }
    return addrs;
}

Result<ResolvedAddr> resolve_endpoint(const config::EndpointAddr& ep) {
    auto all = resolve_endpoint_all(ep);
    if (!all) {
        return std::unexpected(std::move(all.error()));
    }
    return (*all)[0];
}

Result<UniqueFd> create_listen_socket(const config::EndpointAddr& ep,
                                      bool reuseport,
                                      int backlog) {
    auto resolved = resolve_endpoint(ep);
    if (!resolved) return std::unexpected(resolved.error());

    const int family = resolved->addr.ss_family;
    UniqueFd fd(::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return std::unexpected(Error::from_errno(errno, "socket()"));
    }

    const int one = 1;
    if (::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
        return std::unexpected(Error::from_errno(errno, "setsockopt(SO_REUSEADDR)"));
    }
    if (reuseport) {
        if (::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0) {
            return std::unexpected(Error::from_errno(errno, "setsockopt(SO_REUSEPORT)"));
        }
    }
    if (family == AF_INET6) {
        const int zero = 0;
        (void)::setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    }
    // Inherit TCP_NODELAY onto accepted sockets on Linux (saves 1 setsockopt per accept).
    (void)::setsockopt(fd.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    if (::bind(fd.get(), reinterpret_cast<const struct sockaddr*>(&resolved->addr),
               resolved->len) != 0) {
        return std::unexpected(
            Error::from_errno(errno, std::format("bind({})", ep.to_string())));
    }
    if (::listen(fd.get(), backlog) != 0) {
        return std::unexpected(
            Error::from_errno(errno, std::format("listen({})", ep.to_string())));
    }
    return fd;
}

uint16_t get_bound_port(int listen_fd) noexcept {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getsockname(listen_fd, reinterpret_cast<struct sockaddr*>(&ss), &len) != 0) {
        return 0;
    }
    if (ss.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
    }
    return 0;
}

Result<UniqueFd> accept_nonblocking(int listen_fd, std::string& peer_ip_out) {
    peer_ip_out.clear();
    while (true) {
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        const int cfd = ::accept4(listen_fd, reinterpret_cast<struct sockaddr*>(&ss), &len,
                                  SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd >= 0) {
            // V165-MED-03: Take RAII ownership immediately so peer_ip_out allocation cannot leak cfd.
            UniqueFd fd(cfd);
            char ip_buf[INET6_ADDRSTRLEN]{};
            if (ss.ss_family == AF_INET) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
                if (::inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) {
                    peer_ip_out = ip_buf;
                }
            } else if (ss.ss_family == AF_INET6) {
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
                // SEC2-HIGH-09: Unwrap IPv4-mapped IPv6 peers (::ffff:a.b.c.d) to canonical IPv4.
                if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
                    struct in_addr v4{};
                    std::memcpy(&v4.s_addr, &sin6->sin6_addr.s6_addr[12], 4);
                    if (::inet_ntop(AF_INET, &v4, ip_buf, sizeof(ip_buf))) {
                        peer_ip_out = ip_buf;
                    }
                } else if (::inet_ntop(AF_INET6, &sin6->sin6_addr, ip_buf, sizeof(ip_buf))) {
                    peer_ip_out = ip_buf;
                }
            }
            return fd;
        }
        if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return UniqueFd{}; // No more pending connections
        }
        return std::unexpected(Error::from_errno(errno, "accept4()"));
    }
}

Result<UniqueFd> connect_nonblocking(const ResolvedAddr& addr, bool& connected_immediately) {
    connected_immediately = false;
    UniqueFd fd(::socket(addr.addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return std::unexpected(Error::from_errno(errno, "socket()"));
    }
    const int one = 1;
    (void)::setsockopt(fd.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    // V165-MED-03: Per POSIX/Linux connect(2), EINTR on a non-blocking socket continues the
    // handshake asynchronously (retrying connect() fails with EALREADY); treat like EINPROGRESS.
    const int rc = ::connect(
        fd.get(), reinterpret_cast<const struct sockaddr*>(&addr.addr), addr.len);
    if (rc == 0) {
        connected_immediately = true;
        return fd;
    }
    if (errno == EINPROGRESS || errno == EINTR) {
        connected_immediately = false;
        return fd;
    }
    return std::unexpected(Error::from_errno(errno, "connect()"));
}

int check_connect_error(int fd) noexcept {
    int err = 0;
    socklen_t len = sizeof(err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        return errno;
    }
    return err;
}

} // namespace httpccache::net
