#include "proxy/server.hpp"

#include "cache/key.hpp"
#include "config/reloader.hpp"
#include "http/parser.hpp"
#include "net/reactor.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_transport.hpp"
#include "util/secret_file.hpp"
#include "util/unique_fd.hpp"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef HTTPCCACHE_ENABLE_H2
#include "proxy/h2_session.hpp"
#endif
#include "util/clock.hpp"
#include "util/logger.hpp"
#include "util/secure_zero.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <csignal>
#include <fstream>
#include <sched.h>
#include <set>
#include <thread>

namespace httpccache::proxy {

namespace {

// GAP-MED-15 + LOW-N1: Container-aware auto worker count: min(hardware_concurrency,
// sched_getaffinity, cgroup v2 cpu.max / cgroup v1 cfs_quota_us including nested /proc/self/cgroup).
uint32_t detect_effective_cpus() noexcept {
    uint32_t cpus = std::max<uint32_t>(1, std::thread::hardware_concurrency());

    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (::sched_getaffinity(0, sizeof(mask), &mask) == 0) {
        const int aff = CPU_COUNT(&mask);
        if (aff > 0) {
            cpus = std::min<uint32_t>(cpus, static_cast<uint32_t>(aff));
        }
    }

    auto apply_quota = [&](int64_t quota, int64_t period) noexcept {
        if (quota <= 0 || period <= 0) return;
        // Overflow-safe ceil(quota / period), clamped against `cpus` before narrowing.
        const int64_t q = quota / period;
        const int64_t r = quota % period;
        const int64_t ceil_val = (r > 0 && q < INT64_MAX) ? (q + 1) : q;
        const int64_t clamped = std::clamp<int64_t>(ceil_val, 1, static_cast<int64_t>(cpus));
        cpus = std::min<uint32_t>(cpus, static_cast<uint32_t>(clamped));
    };

    try {
        std::string cg_v2_rel;
        std::string cg_v1_rel;
        {
            std::ifstream cg("/proc/self/cgroup");
            std::string line;
            while (std::getline(cg, line)) {
                const size_t c1 = line.find(':');
                if (c1 == std::string::npos) continue;
                const size_t c2 = line.find(':', c1 + 1);
                if (c2 == std::string::npos) continue;
                const std::string_view subsys =
                    std::string_view(line).substr(c1 + 1, c2 - (c1 + 1));
                const std::string_view rel = std::string_view(line).substr(c2 + 1);
                if (subsys.empty()) {
                    cg_v2_rel = std::string(rel);
                } else if (subsys == "cpu" || subsys.find(",cpu,") != std::string_view::npos ||
                           subsys.starts_with("cpu,") || subsys.ends_with(",cpu")) {
                    cg_v1_rel = std::string(rel);
                }
            }
        }

        // cgroup v2: walk from process cgroup directory up to /sys/fs/cgroup/cpu.max
        auto check_v2_dir = [&](const std::string& dir) -> bool {
            std::ifstream f(dir + "/cpu.max");
            std::string quota_s;
            int64_t period = 0;
            if (f >> quota_s >> period && quota_s != "max" && period > 0) {
                const int64_t quota = std::stoll(quota_s);
                if (quota > 0) {
                    apply_quota(quota, period);
                    return true;
                }
            }
            return false;
        };
        bool found_v2 = false;
        if (!cg_v2_rel.empty() && cg_v2_rel.front() == '/' &&
            cg_v2_rel.find("..") == std::string::npos) {
            std::string rel = cg_v2_rel;
            while (true) {
                const std::string dir =
                    (rel == "/" || rel.empty()) ? std::string("/sys/fs/cgroup")
                                                : ("/sys/fs/cgroup" + rel);
                if (check_v2_dir(dir)) found_v2 = true;
                if (rel == "/" || rel.empty()) break;
                const size_t slash = rel.rfind('/');
                if (slash == std::string::npos || slash == 0) {
                    rel = "/";
                } else {
                    rel.resize(slash);
                }
            }
        } else {
            found_v2 = check_v2_dir("/sys/fs/cgroup");
        }

        // cgroup v1 fallback: cpu.cfs_quota_us / cpu.cfs_period_us
        if (!found_v2) {
            auto check_v1_dir = [&](const std::string& dir) {
                std::ifstream fq(dir + "/cpu.cfs_quota_us");
                std::ifstream fp(dir + "/cpu.cfs_period_us");
                int64_t quota = 0;
                int64_t period = 0;
                if (fq >> quota && fp >> period && quota > 0 && period > 0) {
                    apply_quota(quota, period);
                }
            };
            if (!cg_v1_rel.empty() && cg_v1_rel.front() == '/' &&
                cg_v1_rel.find("..") == std::string::npos) {
                std::string rel = cg_v1_rel;
                while (true) {
                    const std::string dir =
                        (rel == "/" || rel.empty()) ? std::string("/sys/fs/cgroup/cpu")
                                                    : ("/sys/fs/cgroup/cpu" + rel);
                    check_v1_dir(dir);
                    if (rel == "/" || rel.empty()) break;
                    const size_t slash = rel.rfind('/');
                    if (slash == std::string::npos || slash == 0) {
                        rel = "/";
                    } else {
                        rel.resize(slash);
                    }
                }
            } else {
                check_v1_dir("/sys/fs/cgroup/cpu");
            }
        }
    } catch (...) {
    }

    return std::max<uint32_t>(1, cpus);
}

// PERF3-H7: Discover allowed logical CPUs ordered with distinct physical cores FIRST
// (preventing workers from colliding on SMT siblings of the same physical core).
std::vector<int> discover_physical_first_cpus() {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (::sched_getaffinity(0, sizeof(mask), &mask) != 0) {
        return {};
    }
    std::vector<int> allowed;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(static_cast<size_t>(cpu), &mask)) {
            allowed.push_back(cpu);
        }
    }
    if (allowed.size() < 2) {
        return {};
    }

    std::vector<int> primaries;
    std::vector<int> siblings;
    std::set<int> seen_cores;
    for (int cpu : allowed) {
        int core_rep = cpu;
        std::ifstream f("/sys/devices/system/cpu/cpu" + std::to_string(cpu) +
                        "/topology/thread_siblings_list");
        if (f.is_open()) {
            int first_id = -1;
            if (f >> first_id && first_id >= 0) {
                core_rep = first_id;
            }
        }
        if (seen_cores.insert(core_rep).second) {
            primaries.push_back(cpu);
        } else {
            siblings.push_back(cpu);
        }
    }
    primaries.insert(primaries.end(), siblings.begin(), siblings.end());
    return primaries;
}

std::vector<std::string> resolve_server_alpn(const config::Config& cfg,
                                             const std::vector<std::string>& configured) {
    // Preserve explicit caller overrides via Server::set_tls_alpn_protocols().
    const bool is_default = (configured.size() == 1 && configured[0] == "http/1.1");
    if (!is_default) {
        return configured;
    }
#ifdef HTTPCCACHE_ENABLE_H2
    if (cfg.server.tls.enabled && cfg.server.tls.http2) {
        return {"h2", "http/1.1"};
    }
#else
    (void)cfg;
#endif
    return {"http/1.1"};
}

std::shared_ptr<const config::Config> make_redacted_runtime_cfg(const config::Config& src) {
    auto copy = std::make_shared<config::Config>(src);
    util::secure_zero_string(copy->admin.auth_token);
    copy->admin.auth_token_loaded_from_file = false;
    return copy;
}

#ifdef HTTPCCACHE_ENABLE_TLS
struct EvpMdCtxGuard {
    EVP_MD_CTX* ptr{nullptr};
    ~EvpMdCtxGuard() noexcept {
        if (ptr != nullptr) {
            EVP_MD_CTX_free(ptr);
        }
    }
};

struct BufferCleanseGuard {
    void* ptr{nullptr};
    size_t len{0};
    ~BufferCleanseGuard() noexcept {
        if (ptr != nullptr && len > 0) {
            OPENSSL_cleanse(ptr, len);
        }
    }
};

struct WatchedTlsFile {
    std::string path;
    bool is_private_key{false};
};

struct TlsFileStatKey {
    dev_t dev{0};
    ino_t ino{0};
    off_t size{0};
    int64_t mtime_sec{0};
    int64_t mtime_nsec{0};
    int64_t ctime_sec{0};
    int64_t ctime_nsec{0};
    mode_t mode{0};

    [[nodiscard]] bool operator==(const TlsFileStatKey&) const noexcept = default;
};

struct TlsWatchStatCache {
    struct Entry {
        std::string path;
        bool is_private_key{false};
        TlsFileStatKey meta{};
        std::array<unsigned char, 32> file_sha256{};
    };
    uint64_t snapshot_gen{0};
    std::vector<Entry> entries;
    std::optional<std::array<unsigned char, 32>> combined_digest;

    void clear() noexcept {
        snapshot_gen = 0;
        entries.clear();
        combined_digest.reset();
    }
};

TlsFileStatKey make_stat_key(const struct stat& st) noexcept {
    return TlsFileStatKey{
        .dev = st.st_dev,
        .ino = st.st_ino,
        .size = st.st_size,
        .mtime_sec = static_cast<int64_t>(st.st_mtim.tv_sec),
        .mtime_nsec = static_cast<int64_t>(st.st_mtim.tv_nsec),
        .ctime_sec = static_cast<int64_t>(st.st_ctim.tv_sec),
        .ctime_nsec = static_cast<int64_t>(st.st_ctim.tv_nsec),
        .mode = st.st_mode,
    };
}

constexpr size_t kMaxHashedFileBytes = 16 * 1024 * 1024;

bool validate_tls_stat(const struct stat& st, bool is_private_key) noexcept {
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > static_cast<off_t>(kMaxHashedFileBytes)) {
        return false;
    }
    if (is_private_key) {
        try {
            return util::validate_secret_file_stat(st, "tls private key").has_value();
        } catch (...) {
            return false;
        }
    }
    return true;
}

std::vector<WatchedTlsFile> collect_unique_tls_files(const config::Config& cfg) {
    std::vector<WatchedTlsFile> files;
    auto add = [&](const std::string& p, bool is_key) {
        if (p.empty()) return;
        files.push_back(WatchedTlsFile{.path = p, .is_private_key = is_key});
    };

    if (cfg.server.tls.enabled) {
        add(cfg.server.tls.cert_file, false);
        add(cfg.server.tls.key_file, true);
        add(cfg.server.tls.client_ca_file, false);
        add(cfg.server.tls.ocsp_staple_file, false);
        add(cfg.server.tls.crl_file, false);
        for (const auto& sni : cfg.server.tls.certificates) {
            add(sni.cert_file, false);
            add(sni.key_file, true);
            add(sni.ocsp_staple_file, false);
        }
    }
    if (cfg.admin.enabled && cfg.admin.tls_enabled) {
        add(cfg.admin.tls_cert_file, false);
        add(cfg.admin.tls_key_file, true);
        add(cfg.admin.tls_client_ca_file, false);
        add(cfg.admin.tls_crl_file, false);
    }
    for (const auto& u : cfg.upstreams) {
        if (!u.tls) continue;
        if (u.tls_verify) {
            if (!u.tls_ca_file.empty()) {
                add(u.tls_ca_file, false);
            }
            if (!u.tls_crl_file.empty()) {
                add(u.tls_crl_file, false);
            }
        }
        add(u.tls_client_cert, false);
        add(u.tls_client_key, true);
    }

    std::sort(files.begin(), files.end(),
              [](const WatchedTlsFile& a, const WatchedTlsFile& b) { return a.path < b.path; });
    std::vector<WatchedTlsFile> unique;
    unique.reserve(files.size());
    for (auto& f : files) {
        if (!unique.empty() && unique.back().path == f.path) {
            unique.back().is_private_key = unique.back().is_private_key || f.is_private_key;
        } else {
            unique.push_back(std::move(f));
        }
    }
    return unique;
}

// Hash a single TLS file using bounded non-blocking reads and OPENSSL_cleanse()
// so private-key bytes never linger on the stack.
bool hash_single_tls_file(const std::string& path,
                          bool is_private_key,
                          TlsFileStatKey& out_meta,
                          std::array<unsigned char, 32>& out_sha256) noexcept {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !validate_tls_stat(st, is_private_key)) {
        return false;
    }
    out_meta = make_stat_key(st);

    EvpMdCtxGuard fmd{EVP_MD_CTX_new()};
    if (!fmd.ptr || EVP_DigestInit_ex(fmd.ptr, EVP_sha256(), nullptr) != 1) {
        return false;
    }

    std::array<unsigned char, 4096> buf{};
    BufferCleanseGuard cleanse{buf.data(), buf.size()};
    size_t total = 0;
    while (total < kMaxHashedFileBytes) {
        const size_t want = std::min(buf.size(), kMaxHashedFileBytes - total);
        const ssize_t n = ::read(fd.get(), buf.data(), want);
        if (n > 0) {
            if (EVP_DigestUpdate(fmd.ptr, buf.data(), static_cast<size_t>(n)) != 1) {
                return false;
            }
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            return false;
        }
        break;
    }
    if (total == 0) {
        return false;
    }
    if (total == kMaxHashedFileBytes) {
        unsigned char extra = 0;
        BufferCleanseGuard cleanse_extra{&extra, 1};
        ssize_t n = 0;
        do {
            n = ::read(fd.get(), &extra, 1);
        } while (n < 0 && errno == EINTR);
        if (n != 0) {
            return false;
        }
    }
    unsigned int dlen = 0;
    return EVP_DigestFinal_ex(fmd.ptr, out_sha256.data(), &dlen) == 1 && dlen == out_sha256.size();
}

// v2.2.1 (#126 #10 & #13): Deduplicate configured TLS files (server + admin + upstreams) and
// optionally fast-path skip re-hashing unchanged (dev, ino, size, mtime, ctime, mode) metadata.
// Cached and uncached computations produce the exact same SHA-256 digest.
[[nodiscard]] std::optional<std::array<unsigned char, 32>> compute_tls_files_fingerprint(
    const config::Config& cfg,
    uint64_t snap_gen = 0,
    TlsWatchStatCache* stat_cache = nullptr) noexcept {
    try {
        const auto files = collect_unique_tls_files(cfg);
        if (files.empty()) {
            std::array<unsigned char, 32> zero{};
            if (stat_cache != nullptr) {
                stat_cache->snapshot_gen = snap_gen;
                stat_cache->entries.clear();
                stat_cache->combined_digest = zero;
            }
            return zero;
        }

        // Fast path: if snapshot & deduplicated path list match and every file's stat metadata
        // is identical, skip all open()/read()/SHA-256 work.
        if (stat_cache != nullptr && stat_cache->combined_digest.has_value() &&
            stat_cache->snapshot_gen == snap_gen && stat_cache->entries.size() == files.size()) {
            bool paths_match = true;
            for (size_t i = 0; i < files.size(); ++i) {
                if (stat_cache->entries[i].path != files[i].path ||
                    stat_cache->entries[i].is_private_key != files[i].is_private_key) {
                    paths_match = false;
                    break;
                }
            }
            if (paths_match) {
                bool all_unchanged = true;
                for (size_t i = 0; i < files.size(); ++i) {
                    struct stat st{};
                    if (::stat(files[i].path.c_str(), &st) != 0 ||
                        !validate_tls_stat(st, files[i].is_private_key)) {
                        stat_cache->clear();
                        return std::nullopt;
                    }
                    if (make_stat_key(st) != stat_cache->entries[i].meta) {
                        all_unchanged = false;
                        break;
                    }
                }
                if (all_unchanged) {
                    return stat_cache->combined_digest;
                }
            }
        }

        EvpMdCtxGuard md{EVP_MD_CTX_new()};
        if (!md.ptr || EVP_DigestInit_ex(md.ptr, EVP_sha256(), nullptr) != 1) {
            if (stat_cache != nullptr) stat_cache->clear();
            return std::nullopt;
        }

        std::vector<TlsWatchStatCache::Entry> next_entries;
        if (stat_cache != nullptr) {
            next_entries.reserve(files.size());
        }

        for (size_t i = 0; i < files.size(); ++i) {
            const auto& f = files[i];
            TlsFileStatKey meta{};
            std::array<unsigned char, 32> fsha{};
            bool reused = false;

            if (stat_cache != nullptr && stat_cache->snapshot_gen == snap_gen &&
                i < stat_cache->entries.size() && stat_cache->entries[i].path == f.path &&
                stat_cache->entries[i].is_private_key == f.is_private_key) {
                struct stat st{};
                if (::stat(f.path.c_str(), &st) == 0 && validate_tls_stat(st, f.is_private_key) &&
                    make_stat_key(st) == stat_cache->entries[i].meta) {
                    meta = stat_cache->entries[i].meta;
                    fsha = stat_cache->entries[i].file_sha256;
                    reused = true;
                }
            }

            if (!reused) {
                if (!hash_single_tls_file(f.path, f.is_private_key, meta, fsha)) {
                    if (stat_cache != nullptr) stat_cache->clear();
                    return std::nullopt;
                }
            }

            const uint64_t plen = static_cast<uint64_t>(f.path.size());
            const uint64_t fsize = static_cast<uint64_t>(meta.size);
            if (EVP_DigestUpdate(md.ptr, &plen, sizeof(plen)) != 1 ||
                EVP_DigestUpdate(md.ptr, f.path.data(), f.path.size()) != 1 ||
                EVP_DigestUpdate(md.ptr, &fsize, sizeof(fsize)) != 1 ||
                EVP_DigestUpdate(md.ptr, fsha.data(), fsha.size()) != 1) {
                if (stat_cache != nullptr) stat_cache->clear();
                return std::nullopt;
            }

            if (stat_cache != nullptr) {
                next_entries.push_back(TlsWatchStatCache::Entry{
                    .path = f.path,
                    .is_private_key = f.is_private_key,
                    .meta = meta,
                    .file_sha256 = fsha,
                });
            }
        }

        std::array<unsigned char, 32> digest{};
        unsigned int digest_len = 0;
        if (EVP_DigestFinal_ex(md.ptr, digest.data(), &digest_len) != 1 ||
            digest_len != digest.size()) {
            if (stat_cache != nullptr) stat_cache->clear();
            return std::nullopt;
        }
        if (stat_cache != nullptr) {
            stat_cache->snapshot_gen = snap_gen;
            stat_cache->entries = std::move(next_entries);
            stat_cache->combined_digest = digest;
        }
        return digest;
    } catch (...) {
        if (stat_cache != nullptr) stat_cache->clear();
        return std::nullopt;
    }
}
#endif

} // namespace

struct Server::SignalLoopDnsBridge {
    std::mutex mu;
    std::mutex callback_mu;
    Server* server{nullptr};
    bool shutting_down{false};
};

Server::Server(std::shared_ptr<const config::Config> initial_cfg,
               std::string config_path,
               std::optional<LogLevel> cli_log_level_override,
               std::optional<LogLevel> initial_file_log_level)
    : config_path_(std::move(config_path)),
      cli_log_level_override_(cli_log_level_override),
      last_file_log_level_(initial_file_log_level),
      dns_bridge_(std::make_shared<SignalLoopDnsBridge>()) {
    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->cfg = std::move(initial_cfg);
    active_snapshot_ = std::move(snap);
}

Server::~Server() {
    shutdown_gracefully();
}

std::shared_ptr<const RuntimeSnapshot> Server::load_active_snapshot() const noexcept {
    std::scoped_lock lk(snapshot_mu_);
    return active_snapshot_;
}

void Server::store_active_snapshot(std::shared_ptr<const RuntimeSnapshot> snap) noexcept {
    std::scoped_lock lk(snapshot_mu_);
    active_snapshot_ = std::move(snap);
}

bool Server::apply_dns_refresh_sync(const upstream::DnsRefresher::ResolvedMap& resolved_map) {
    if (draining_.load(std::memory_order_acquire)) return false;
    std::scoped_lock lk(reload_apply_mu_);
    if (draining_.load(std::memory_order_acquire)) return false;
    auto base_snap = load_active_snapshot();
    if (!base_snap || !base_snap->cfg) return false;

    SnapshotBuildOptions opts;
    opts.pre_resolved = &resolved_map;
    opts.allow_prev_dns_fallback = true;
    opts.reuse_prev_tls = true;
    opts.cancel_flag = &draining_;

    auto new_snap = build_runtime_snapshot(
        base_snap->cfg, base_snap.get(),
        resolve_server_alpn(*base_snap->cfg, tls_alpn_protocols_), opts);
    if (!new_snap) {
        log_error("dns", "dns_refresh snapshot rebuild failed: {}", new_snap.error().format());
        return false;
    }
    std::vector<upstream::ProbeTarget> probe_targets;
    if (health_checker_) {
        probe_targets = build_probe_targets(**new_snap);
    }
    if (health_checker_) {
        health_checker_->update_targets(std::move(probe_targets));
    }
    store_active_snapshot(*new_snap);
    for (auto& w : workers_) {
        try {
            w->post(EvReloadSnapshot{.snapshot = *new_snap});
        } catch (...) {
        }
    }
    log_info("dns", "published refreshed DNS runtime snapshot gen={}", (*new_snap)->generation);
    return true;
}

VoidResult Server::start() {
    if (started_) return {};
    draining_.store(false, std::memory_order_release);

    auto initial_cfg = load_active_snapshot()->cfg;
    Logger::instance().set_level(initial_cfg->server.log_level);

    // v2.2.1 (#126 #9): Copy admin config locally for AdminServer (AdminConfig's dtor wipes its
    // auth_token) and store a redacted copy on RuntimeSnapshot::cfg so workers never hold secrets.
    config::AdminConfig admin_cfg = initial_cfg->admin;
    auto runtime_cfg = make_redacted_runtime_cfg(*initial_cfg);

#ifdef HTTPCCACHE_ENABLE_TLS
    // v2.2.1 (#126 #4): Compute TLS files fingerprint BEFORE loading certs in build_runtime_snapshot()
    // so a rotation during startup can never poison tls_watch_baseline_.
    const auto pre_tls_fp = compute_tls_files_fingerprint(*runtime_cfg);
#endif

    auto snap = build_runtime_snapshot(
        runtime_cfg, nullptr, resolve_server_alpn(*runtime_cfg, tls_alpn_protocols_));
    if (!snap) return std::unexpected(snap.error());
    store_active_snapshot(std::move(*snap));
    auto cur_snap = load_active_snapshot();

    cache_mgr_ = std::make_unique<cache::CacheManager>(initial_cfg->cache, SystemClock::instance());
    if (auto r = cache_mgr_->start(); !r) {
        return r;
    }

    uint32_t num_workers = initial_cfg->server.workers;
    if (num_workers == 0) {
        num_workers = initial_cfg->server.reuseport ? detect_effective_cpus() : 1u;
    }

    // Wire Singleflight single & batched wakeup callbacks to target worker's eventfd inbox.
    cache_mgr_->coalesce().set_wakeup_fn(
        [this](uint16_t reactor_id, cache::CoalesceNotification notif) {
            if (reactor_id < workers_.size()) {
                workers_[reactor_id]->post(EvCoalesceDone{.notif = std::move(notif)});
            }
        });
    cache_mgr_->coalesce().set_batch_wakeup_fn(
        [this](uint16_t reactor_id, std::vector<cache::CoalesceNotification>& batch) {
            if (reactor_id < workers_.size() && !batch.empty()) {
                workers_[reactor_id]->post_coalesce_batch(batch);
                batch.clear();
            }
        });

    worker_stats_ = std::vector<WorkerStats>(num_workers);
    workers_.reserve(num_workers);

    config::EndpointAddr bind_addr = initial_cfg->server.listen;
    if (!initial_cfg->server.reuseport && num_workers > 1) {
        cache_mgr_->shutdown();
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, "server.reuseport=false requires server.workers=1"));
    }
    const bool use_reuseport = initial_cfg->server.reuseport;
    const int backlog = static_cast<int>(
        std::min<uint32_t>(initial_cfg->server.backlog, static_cast<uint32_t>(INT_MAX)));

    // V166-HIGH-01: RAII rollback guard guarantees started workers are always drained/joined and
    // CacheManager is shut down before ~Worker() even if an exception (e.g. pids_limit/ENOMEM)
    // escapes Server::start() before started_ = true.
    struct StartupRollbackGuard {
        Server& srv;
        bool armed{true};
        void run() noexcept {
            if (!armed) return;
            armed = false;
            try {
                srv.draining_.store(true, std::memory_order_release);
                if (srv.dns_bridge_) {
                    {
                        std::scoped_lock lk(srv.dns_bridge_->mu);
                        srv.dns_bridge_->shutting_down = true;
                        srv.dns_bridge_->server = nullptr;
                    }
                    std::scoped_lock cb_lk(srv.dns_bridge_->callback_mu);
                }
                if (srv.dns_refresher_) {
                    srv.dns_refresher_->request_stop();
                }
#ifdef HTTPCCACHE_ENABLE_TLS
                srv.stop_tls_watcher();
#endif
                if (srv.health_checker_) {
                    srv.health_checker_->stop();
                    srv.health_checker_.reset();
                }
                const MonotonicNs now_ns =
                    SystemClock::instance().now_mono().time_since_epoch().count();
                // V167-HIGH-02: Non-allocating noexcept drain trigger cannot fail under OOM.
                for (auto& w : srv.workers_) {
                    w->request_drain(now_ns);
                }
                for (auto& w : srv.workers_) {
                    w->join();
                }
                if (srv.admin_server_) {
                    srv.admin_server_->stop();
                    srv.admin_server_.reset();
                }
                // SEC3-HIGH-06: Shut down CacheManager (joining L2 reader threads that hold raw
                // Worker*) BEFORE destroying workers_, matching shutdown_gracefully() order.
                if (srv.cache_mgr_) {
                    srv.cache_mgr_->shutdown();
                }
                srv.workers_.clear();
                if (srv.dns_refresher_) {
                    (void)srv.dns_refresher_->stop(std::chrono::milliseconds(250));
                    srv.dns_refresher_.reset();
                }
            } catch (...) {
            }
        }
        ~StartupRollbackGuard() noexcept { run(); }
    } startup_guard{*this};

    for (uint32_t i = 0; i < num_workers; ++i) {
        auto w = std::make_unique<Worker>(
            static_cast<uint16_t>(i), *cache_mgr_, worker_stats_[i], cur_snap);
#ifdef HTTPCCACHE_ENABLE_TLS
        if (initial_cfg->server.tls.enabled) {
            w->set_client_transport_factory(
                [](UniqueFd fd, const RuntimeSnapshot& s) -> std::unique_ptr<net::Transport> {
                    if (!s.server_tls_ctx) return nullptr;
                    auto tls = net::TlsTransport::create_server(std::move(fd), s.server_tls_ctx);
                    if (!tls) {
                        log_warn("tls", "client transport create failed: {}", tls.error().format());
                        return nullptr;
                    }
                    return std::move(*tls);
                });
        }
        w->set_upstream_transport_factory(
            [](UniqueFd fd,
               const config::UpstreamConfig& ucfg,
               const upstream::BackendInfo& backend) -> std::unique_ptr<net::Transport> {
                if (!ucfg.tls) {
                    return std::make_unique<net::PlainTcpTransport>(std::move(fd));
                }
                if (!backend.tls_ctx) {
                    log_warn("tls", "upstream={} backend={} missing TlsClientContext",
                             ucfg.name, backend.endpoint_key);
                    return nullptr;
                }
                auto tls = net::TlsTransport::create_client(
                    std::move(fd), backend.tls_ctx, backend.endpoint.host);
                if (!tls) {
                    log_warn("tls", "upstream={} backend={} tls init failed: {}",
                             ucfg.name, backend.endpoint_key, tls.error().format());
                    return nullptr;
                }
                return std::move(*tls);
            });
#endif
        if (alpn_handoff_handler_) {
            w->set_alpn_handoff_handler(alpn_handoff_handler_);
        }
#ifdef HTTPCCACHE_ENABLE_H2
        else if (initial_cfg->server.tls.enabled) {
            w->set_alpn_handoff_handler(
                [](Worker& worker,
                   std::string_view alpn,
                   std::unique_ptr<net::Transport> transport,
                   std::string peer_ip) -> bool {
                    if (alpn != "h2") {
                        return false;
                    }
                    const uint64_t cid = worker.next_conn_id();
                    const shield::ClientNetKey net_key =
                        worker.active_alpn_handoff_net_key().value_or(shield::ClientNetKey{});
                    const shield::ClientIpAddr ip_addr =
                        worker.active_alpn_handoff_ip_addr().value_or(shield::ClientIpAddr{});
                    auto h2 = std::make_unique<Http2ClientSession>(
                        worker, cid, std::move(transport), std::move(peer_ip), net_key, ip_addr);
                    return worker.adopt_client_session(cid, std::move(h2));
                });
        }
#endif
        if (auto r = w->bind_listener(bind_addr, use_reuseport, backlog); !r) {
            startup_guard.run();
            return r;
        }
        if (i == 0) {
            bound_port_ = w->bound_port();
            if (bind_addr.port == 0) {
                bind_addr.port = bound_port_;
            }
        }
        workers_.push_back(std::move(w));
    }

    // SEC-23: start all Worker reactors BEFORE starting HealthChecker so on_unhealthy_
    // can never race against Reactor::init() on efd_.
    // PERF3-H7: Pin workers to distinct physical cores first when cpu_affinity is enabled.
    const std::vector<int> pin_order =
        (initial_cfg->server.cpu_affinity && num_workers > 1) ? discover_physical_first_cpus()
                                                              : std::vector<int>{};
    for (size_t i = 0; i < workers_.size(); ++i) {
        const int target_cpu =
            !pin_order.empty() ? pin_order[i % pin_order.size()] : -1;
        if (auto r = workers_[i]->start(target_cpu); !r) {
            startup_guard.run();
            return r;
        }
    }

    health_checker_ = std::make_unique<upstream::HealthChecker>(
        [this](const std::string& endpoint_key) {
            for (auto& w : workers_) {
                w->post(EvPurgeBackendIdle{.endpoint_key = endpoint_key});
            }
        });
    if (auto r = health_checker_->start(build_probe_targets(*cur_snap)); !r) {
        startup_guard.run();
        return r;
    }

    if (initial_cfg->admin.enabled) {
        AdminHooks hooks;
        hooks.aggregate_stats = [this]() { return stats_snapshot(); };
        hooks.cache_metrics = [this]() -> CacheMetrics {
            CacheMetrics m;
            if (!cache_mgr_) return m;
            m.l1_bytes_used = cache_mgr_->l1().total_bytes_used();
            m.l1_entries = cache_mgr_->l1().total_entries();
            m.inflight_fetch_bytes = cache_mgr_->inflight_fetch_bytes();
            if (auto* l2 = cache_mgr_->l2()) {
                m.l2_enabled = true;
                m.l2_index_entries = l2->indexed_entries();
                m.l2_writes_completed = l2->writes_completed();
                m.l2_write_drops = l2->write_drops();
                m.l2_read_sheds = l2->read_sheds();
            }
            return m;
        };
        hooks.backend_health = [this]() -> std::vector<BackendHealthMetric> {
            std::vector<BackendHealthMetric> out;
            auto snap_now = load_active_snapshot();
            if (!snap_now) return out;
            for (const auto& cluster : snap_now->clusters) {
                for (const auto& b : cluster.backends) {
                    const bool up =
                        b.health ? b.health->active_healthy.load(std::memory_order_acquire) : true;
                    out.push_back(BackendHealthMetric{
                        .cluster = cluster.cfg.name,
                        .backend = b.endpoint_key,
                        .up = up,
                        .required = cluster.cfg.required_for_readyz,
                    });
                }
            }
            return out;
        };
        hooks.has_healthy_backend = [this]() -> bool {
            auto snap_now = load_active_snapshot();
            if (!snap_now) return true;
            bool any_backend = false;
            for (const auto& cluster : snap_now->clusters) {
                for (const auto& b : cluster.backends) {
                    any_backend = true;
                    if (!b.health || b.health->active_healthy.load(std::memory_order_acquire)) {
                        return true;
                    }
                }
            }
            return !any_backend;
        };
        hooks.is_draining = [this]() { return draining_.load(std::memory_order_acquire); };
        hooks.record_purge_request = [this]() {
            WorkerStats::inc(admin_purge_stats_.purge_requests);
        };
        auto purge_uri_impl = [this](std::string_view scheme, std::string_view host,
                                     std::string_view uri, bool soft) -> uint64_t {
            if (!cache_mgr_) return 0;
            auto snap_now = load_active_snapshot();
            const cache::PurgeMode mode = soft ? cache::PurgeMode::Soft : cache::PurgeMode::Hard;

            // v2.2.1 (#128 High #5): Canonicalize path (unreserved %xx decode, // collapse, and
            // dot-segment collapse when reject_dot_segments=false) BEFORE route matching and
            // query-string normalization so percent-encoded/dot paths hit the exact route policy.
            const bool reject_dot = cache_mgr_->reject_dot_segments();
            const std::string canon_uri = cache::canonicalize_purge_target_uri(uri, reject_dot);
            std::string_view canon_path = canon_uri;
            if (const size_t qpos = canon_path.find('?'); qpos != std::string_view::npos) {
                canon_path = canon_path.substr(0, qpos);
            }

            auto purge_one_scheme = [&](std::string_view s) -> uint64_t {
                std::string norm_host;
                if (!http::HttpParser::validate_and_normalize_host(host, s, norm_host)) {
                    return 0;
                }
                std::string normalized_uri;
                std::string_view effective_uri = canon_uri;
                if (snap_now) {
                    if (const auto route = snap_now->routes.match(norm_host, canon_path);
                        route && !route->query_key_policy.is_identity()) {
                        normalized_uri =
                            cache::normalize_target_uri_query(canon_uri, route->query_key_policy);
                        effective_uri = normalized_uri;
                    }
                }
                return cache_mgr_->purge_uri(s, norm_host, effective_uri, mode, /*stats=*/nullptr);
            };

            uint64_t evicted = 0;
            if (!scheme.empty()) {
                evicted = purge_one_scheme(scheme);
            } else {
                const bool has_trusted =
                    (snap_now && snap_now->cfg && !snap_now->cfg->server.trusted_proxies.empty());
                if (has_trusted) {
                    evicted += purge_one_scheme("http");
                    evicted += purge_one_scheme("https");
                } else {
                    const std::string_view default_s =
                        (snap_now && snap_now->cfg)
                            ? (snap_now->cfg->server.tls.enabled
                                   ? std::string_view("https")
                                   : std::string_view(snap_now->cfg->server.default_scheme))
                            : std::string_view("http");
                    evicted = purge_one_scheme(default_s);
                }
            }
            if (evicted > 0) {
                WorkerStats::inc(admin_purge_stats_.purge_evictions, evicted);
            }
            return evicted;
        };
        auto purge_tag_impl = [this](std::string_view tag, bool soft) -> uint64_t {
            if (!cache_mgr_) return 0;
            const cache::PurgeMode mode = soft ? cache::PurgeMode::Soft : cache::PurgeMode::Hard;
            const uint64_t evicted = cache_mgr_->purge_tag(tag, mode, /*stats=*/nullptr);
            if (evicted > 0) {
                WorkerStats::inc(admin_purge_stats_.purge_evictions, evicted);
            }
            return evicted;
        };
        hooks.purge_uri = [purge_uri_impl](std::string_view host, std::string_view uri,
                                           std::string_view scheme) -> uint64_t {
            return purge_uri_impl(scheme, host, uri, /*soft=*/false);
        };
        hooks.purge_tag = [purge_tag_impl](std::string_view tag) -> uint64_t {
            return purge_tag_impl(tag, /*soft=*/false);
        };
        hooks.purge_uri_mode = purge_uri_impl;
        hooks.purge_tag_mode = purge_tag_impl;
        hooks.purge_prefix_mode = [this](std::string_view scheme, std::string_view host,
                                         std::string_view prefix, bool soft) -> uint64_t {
            if (!cache_mgr_) return 0;
            auto snap_now = load_active_snapshot();
            const cache::PurgeMode mode = soft ? cache::PurgeMode::Soft : cache::PurgeMode::Hard;
            auto purge_one_scheme = [&](std::string_view s) -> uint64_t {
                std::string norm_host;
                if (!http::HttpParser::validate_and_normalize_host(host, s, norm_host)) {
                    return 0;
                }
                return cache_mgr_->purge_prefix(s, norm_host, prefix, mode, /*stats=*/nullptr);
            };

            uint64_t evicted = 0;
            if (!scheme.empty()) {
                evicted = purge_one_scheme(scheme);
            } else {
                const bool has_trusted =
                    (snap_now && snap_now->cfg && !snap_now->cfg->server.trusted_proxies.empty());
                if (has_trusted) {
                    evicted += purge_one_scheme("http");
                    evicted += purge_one_scheme("https");
                } else {
                    const std::string_view default_s =
                        (snap_now && snap_now->cfg)
                            ? (snap_now->cfg->server.tls.enabled
                                   ? std::string_view("https")
                                   : std::string_view(snap_now->cfg->server.default_scheme))
                            : std::string_view("http");
                    evicted = purge_one_scheme(default_s);
                }
            }
            if (evicted > 0) {
                WorkerStats::inc(admin_purge_stats_.purge_evictions, evicted);
            }
            return evicted;
        };
        hooks.l2_stats = [this]() -> AdminL2Stats {
            AdminL2Stats out;
            if (!cache_mgr_) return out;
            const auto st = cache_mgr_->l2_stats();
            out.io_errors = st.io_errors;
            out.crc_errors = st.crc_errors;
            out.tombstone_drops = st.tombstone_drops;
            out.tag_index_bytes = st.tag_index_bytes;
            out.tag_index_sheds = st.tag_index_sheds;
            return out;
        };
        hooks.ingress_tls_cert_not_after_epoch = [this]() -> int64_t {
#ifdef HTTPCCACHE_ENABLE_TLS
            auto snap_now = load_active_snapshot();
            if (snap_now && snap_now->server_tls_ctx) {
                return snap_now->server_tls_ctx->cert_not_after_epoch();
            }
#endif
            return 0;
        };
        hooks.admin_tls_cert_not_after_epoch = [this]() -> int64_t {
#ifdef HTTPCCACHE_ENABLE_TLS
            return admin_server_ ? admin_server_->tls_cert_not_after_epoch() : 0;
#else
            return 0;
#endif
        };
        hooks.tls_cert_not_after_epoch = [ingress_fn = hooks.ingress_tls_cert_not_after_epoch,
                                          admin_fn = hooks.admin_tls_cert_not_after_epoch]() -> int64_t {
            const int64_t srv_exp = ingress_fn ? ingress_fn() : 0;
            const int64_t adm_exp = admin_fn ? admin_fn() : 0;
            if (srv_exp > 0 && adm_exp > 0) {
                return std::min(srv_exp, adm_exp);
            }
            return (srv_exp > 0) ? srv_exp : adm_exp;
        };
        hooks.config_reload_success = [this]() -> bool {
            return last_reload_success_.load(std::memory_order_acquire);
        };
        hooks.config_reload_total = [this]() -> uint64_t {
            return reload_total_.load(std::memory_order_relaxed);
        };
        hooks.workers_healthy = [this]() -> bool {
            if (workers_.empty()) return true;
            const int64_t now_ms =
                SystemClock::instance().now_mono().time_since_epoch().count() / 1'000'000LL;
            constexpr int64_t kMaxStaleMs = 15'000;
            for (const auto& w : workers_) {
                const int64_t hb = w->last_heartbeat_ms();
                if (hb <= 0 || (now_ms - hb) > kMaxStaleMs) {
                    return false;
                }
            }
            return true;
        };
        hooks.all_clusters_healthy = [this]() -> bool {
            auto snap_now = load_active_snapshot();
            if (!snap_now) return true;
            for (const auto& cluster : snap_now->clusters) {
                if (cluster.backends.empty()) continue;
                bool cluster_ok = false;
                for (const auto& b : cluster.backends) {
                    if (!b.health || b.health->active_healthy.load(std::memory_order_acquire)) {
                        cluster_ok = true;
                        break;
                    }
                }
                if (!cluster_ok) return false;
            }
            return true;
        };
        hooks.readiness_ok = [this, workers_ok = hooks.workers_healthy]() -> bool {
            if (draining_.load(std::memory_order_acquire)) return false;
            if (workers_ok && !workers_ok()) return false;
            auto snap_now = load_active_snapshot();
            if (!snap_now || !snap_now->cfg) return true;
            const auto policy = snap_now->cfg->admin.readiness_policy;
            if (policy == config::ReadinessPolicy::DrainOnly) {
                return true;
            }
            if (policy == config::ReadinessPolicy::AnyCluster) {
                bool any_backend = false;
                for (const auto& cluster : snap_now->clusters) {
                    for (const auto& b : cluster.backends) {
                        any_backend = true;
                        if (!b.health || b.health->active_healthy.load(std::memory_order_acquire)) {
                            return true;
                        }
                    }
                }
                return !any_backend;
            }
            const bool only_required = (policy == config::ReadinessPolicy::RequiredClusters);
            for (const auto& cluster : snap_now->clusters) {
                if (only_required && !cluster.cfg.required_for_readyz) continue;
                if (cluster.backends.empty()) continue;
                bool cluster_ok = false;
                for (const auto& b : cluster.backends) {
                    if (!b.health || b.health->active_healthy.load(std::memory_order_acquire)) {
                        cluster_ok = true;
                        break;
                    }
                }
                if (!cluster_ok) return false;
            }
            return true;
        };
        hooks.route_names = [this]() -> std::vector<std::string> {
            auto snap_now = load_active_snapshot();
            return snap_now ? snap_now->route_names : std::vector<std::string>{};
        };
        hooks.upstream_names = [this]() -> std::vector<std::string> {
            auto snap_now = load_active_snapshot();
            return snap_now ? snap_now->upstream_names : std::vector<std::string>{};
        };

        admin_server_ = std::make_unique<admin::AdminServer>(std::move(admin_cfg), std::move(hooks));
        if (auto r = admin_server_->start(); !r) {
            startup_guard.run();
            return r;
        }
#ifdef HTTPCCACHE_ENABLE_TLS
        if (cur_snap->admin_tls_ctx) {
            admin_server_->update_tls_context(cur_snap->admin_tls_ctx);
        }
#endif
    }

    {
        std::scoped_lock lk(dns_bridge_->mu);
        dns_bridge_->server = this;
        dns_bridge_->shutting_down = false;
    }
    dns_refresher_ = std::make_unique<upstream::DnsRefresher>(
        [bridge = dns_bridge_](const upstream::DnsRefresher::ResolvedMap& resolved_map) -> bool {
            std::scoped_lock cb_lk(bridge->callback_mu);
            Server* srv = nullptr;
            {
                std::scoped_lock lk(bridge->mu);
                if (bridge->shutting_down || bridge->server == nullptr) {
                    return false;
                }
                srv = bridge->server;
            }
            return srv->apply_dns_refresh_sync(resolved_map);
        });
    if (auto r = dns_refresher_->start(cur_snap->cfg, extract_dns_baselines(*cur_snap)); !r) {
        startup_guard.run();
        return r;
    }

#ifdef HTTPCCACHE_ENABLE_TLS
    {
        std::scoped_lock lk(tls_watch_mu_);
        tls_watch_stop_ = false;
    }
    configure_tls_watcher(cur_snap->cfg->server.tls.auto_reload_interval_ms, pre_tls_fp);
#endif

    started_ = true;
    stopped_ = false;
    startup_guard.armed = false;
    log_info("server",
             "started listen={}:{} workers={} routes={} upstreams={} l0={} l1_mib={} l2={} log_level={}",
             initial_cfg->server.listen.host, bound_port_, num_workers,
             initial_cfg->routes.size(), initial_cfg->upstreams.size(),
             initial_cfg->cache.l0.enabled ? "on" : "off",
             initial_cfg->cache.l1.max_bytes / (1024 * 1024),
             initial_cfg->cache.l2.enabled ? "on" : "off",
             to_string(initial_cfg->server.log_level));
    if (Logger::instance().should_log(LogLevel::Debug)) {
        for (const auto& rt : initial_cfg->routes) {
            log_debug("server", "route host={} prefix={} upstream={} cache={} strip_prefix={}",
                      rt.host, rt.prefix, rt.upstream, rt.cache_enabled ? "on" : "off",
                      rt.strip_prefix ? "on" : "off");
        }
    }
    return {};
}

VoidResult Server::run_signal_loop() {
    net::SignalWatcher watcher;
    if (auto r = watcher.init(); !r) return r;

    net::Reactor main_reactor;
    if (auto r = main_reactor.init(); !r) return r;

    // SEC2-MED-08 + SEC3-LOW-05 + v1.7.0: Shared-ownership reload handoff with bounded 250ms
    // cv wait + safe detach on SIGTERM so stuck getaddrinfo() never blocks graceful shutdown.
    // ZERO raw `this` or stack-reference captures inside reload_thread!
    struct PendingReloadResult {
        bool from_file{true};
        std::shared_ptr<const RuntimeSnapshot> new_snap;
        std::vector<upstream::ProbeTarget> probe_targets;
        std::vector<std::string> restart_required;
        size_t live_changes{0};
        std::optional<LogLevel> new_file_log_level;
        bool clear_cli_override{false};
        std::optional<std::string> new_admin_auth_token;
#ifdef HTTPCCACHE_ENABLE_TLS
        std::optional<TlsFilesDigest> pre_tls_fp;
#endif
        std::optional<Error> error;

        ~PendingReloadResult() noexcept {
            if (new_admin_auth_token) {
                util::secure_zero_string(*new_admin_auth_token);
            }
        }
    };
    struct ReloadSharedState {
        std::mutex mu;
        std::condition_variable cv;
        std::optional<PendingReloadResult> result;
        net::Reactor* reactor{nullptr};
        std::atomic<bool> shutting_down{false};
        bool reactor_alive{true};
        bool done{false};
    };
    auto reload_shared = std::make_shared<ReloadSharedState>();
    reload_shared->reactor = &main_reactor;
    bool reload_in_flight = false;
    bool reload_queued_again = false;
    std::thread reload_thread;

    auto launch_reload = [&](bool from_file) {
        if (from_file && config_path_.empty()) {
            log_warn("server", "received SIGHUP but no config path set");
            return;
        }
        if (reload_in_flight) {
            if (from_file) {
                reload_queued_again = true;
            }
            return;
        }
        if (reload_thread.joinable()) {
            reload_thread.join();
        }
        {
            std::scoped_lock lk(reload_shared->mu);
            reload_shared->result.reset();
            reload_shared->done = false;
        }
        // V166-HIGH-03 + V166-LOW-02: Guard reload_thread spawn & body against OOM/pids_limit so
        // reload failures never terminate a live daemon, and pre-build probe_targets off-thread.
        try {
            const std::string path_copy = from_file ? config_path_ : std::string{};
            auto base_snap = load_active_snapshot();
            const auto cli_ovr = cli_log_level_override_;
            const auto last_file_lvl = last_file_log_level_;
            const auto alpn_copy = tls_alpn_protocols_;
            const bool build_probes = (health_checker_ != nullptr);
            reload_thread = std::thread([from_file, path_copy, base_snap, cli_ovr, last_file_lvl,
                                         alpn_copy, build_probes, reload_shared]() {
                PendingReloadResult out;
                out.from_file = from_file;
                try {
                    if (from_file) {
                        auto parsed = config::load_config_file(path_copy);
                        if (!parsed) {
                            out.error = parsed.error();
                        } else {
                            config::Config adjusted = *parsed;
                            out.new_file_log_level = parsed->server.log_level;
                            if (cli_ovr.has_value()) {
                                if (last_file_lvl.has_value() &&
                                    parsed->server.log_level != *last_file_lvl) {
                                    out.clear_cli_override = true;
                                } else {
                                    adjusted.server.log_level = *cli_ovr;
                                }
                            }
                            auto plan = config::merge_for_hot_reload(*base_snap->cfg, adjusted);
                            if (!plan) {
                                out.error = plan.error();
                            } else {
                                const bool auth_file_changed =
                                    std::find(plan->diff.restart_required.begin(),
                                              plan->diff.restart_required.end(),
                                              "admin.auth_token_file") !=
                                    plan->diff.restart_required.end();
                                if (!auth_file_changed) {
                                    out.new_admin_auth_token = plan->effective->admin.auth_token;
                                }
                                auto redacted_cfg = make_redacted_runtime_cfg(*plan->effective);
#ifdef HTTPCCACHE_ENABLE_TLS
                                // v2.2.1 (#126 #4): Compute fingerprint BEFORE build_runtime_snapshot().
                                out.pre_tls_fp = compute_tls_files_fingerprint(*redacted_cfg);
#endif
                                SnapshotBuildOptions build_opts;
                                build_opts.cancel_flag = &reload_shared->shutting_down;
                                auto built = build_runtime_snapshot(
                                    redacted_cfg, base_snap.get(),
                                    resolve_server_alpn(*redacted_cfg, alpn_copy), build_opts);
                                if (!built) {
                                    out.error = built.error();
                                } else {
                                    if (build_probes &&
                                        !reload_shared->shutting_down.load(
                                            std::memory_order_acquire)) {
                                        out.probe_targets = build_probe_targets(**built);
                                    }
                                    out.new_snap = std::move(*built);
                                    out.restart_required = std::move(plan->diff.restart_required);
                                    out.live_changes = plan->diff.live_changes.size();
                                }
                            }
                        }
                    } else {
                        SnapshotBuildOptions build_opts;
                        build_opts.cancel_flag = &reload_shared->shutting_down;
                        auto built = build_runtime_snapshot(
                            base_snap->cfg, base_snap.get(),
                            resolve_server_alpn(*base_snap->cfg, alpn_copy), build_opts);
                        if (!built) {
                            out.error = built.error();
                        } else {
                            if (build_probes &&
                                !reload_shared->shutting_down.load(std::memory_order_acquire)) {
                                out.probe_targets = build_probe_targets(**built);
                            }
                            out.new_snap = std::move(*built);
                        }
                    }
                } catch (const std::exception& ex) {
                    out.new_snap.reset();
                    out.probe_targets.clear();
                    try {
                        out.error = Error::make(ErrorCode::InternalError, ex.what());
                    } catch (...) {
                        Error fallback{};
                        fallback.code = ErrorCode::InternalError;
                        out.error = std::move(fallback);
                    }
                } catch (...) {
                    out.new_snap.reset();
                    out.probe_targets.clear();
                    Error fallback{};
                    fallback.code = ErrorCode::InternalError;
                    out.error = std::move(fallback);
                }
                {
                    std::scoped_lock lk(reload_shared->mu);
                    reload_shared->result = std::move(out);
                    reload_shared->done = true;
                    if (reload_shared->reactor_alive && reload_shared->reactor != nullptr) {
                        reload_shared->reactor->notify_wakeup();
                    }
                }
                reload_shared->cv.notify_all();
            });
            reload_in_flight = true;
        } catch (const std::exception& ex) {
            try {
                log_error("server", "reload launch failed: {}", ex.what());
            } catch (...) {
            }
        } catch (...) {
            try {
                log_error("server", "reload launch failed: unknown error");
            } catch (...) {
            }
        }
    };

    main_reactor.set_wakeup_handler([&]() {
        std::optional<PendingReloadResult> res;
        {
            std::scoped_lock lk(reload_shared->mu);
            res.swap(reload_shared->result);
        }
        if (res) {
            if (reload_thread.joinable()) {
                reload_thread.join();
            }
            reload_in_flight = false;

            try {
                if (res->error) {
                    if (res->from_file) {
                        reload_total_.fetch_add(1, std::memory_order_relaxed);
                        last_reload_success_.store(false, std::memory_order_release);
                    }
                    log_error("server", "{} reload rejected: {}",
                              res->from_file ? "SIGHUP" : "DNS", res->error->format());
                } else if (res->new_snap) {
                    std::scoped_lock apply_lk(reload_apply_mu_);
                    if (res->from_file) {
                        if (res->clear_cli_override) cli_log_level_override_.reset();
                        if (res->new_file_log_level) last_file_log_level_ = res->new_file_log_level;
                        for (const auto& field : res->restart_required) {
                            try {
                                log_warn("reload", "field={} requires restart; keeping active value",
                                         field);
                            } catch (...) {
                            }
                        }
                        Logger::instance().set_level(res->new_snap->cfg->server.log_level);
                        cache_mgr_->apply_live_config(res->new_snap->cfg->cache);
                        if (admin_server_) {
                            admin_server_->update_readiness_policy(
                                res->new_snap->cfg->admin.readiness_policy);
                            if (res->new_admin_auth_token) {
                                admin_server_->update_auth_token(*res->new_admin_auth_token);
                                util::secure_zero_string(*res->new_admin_auth_token);
                                res->new_admin_auth_token.reset();
                            }
#ifdef HTTPCCACHE_ENABLE_TLS
                            if (res->new_snap->admin_tls_ctx) {
                                admin_server_->update_tls_context(res->new_snap->admin_tls_ctx);
                            }
#endif
                        }
                        if (dns_refresher_) {
                            dns_refresher_->update_config(
                                res->new_snap->cfg, extract_dns_baselines(*res->new_snap));
                        }
                        reload_total_.fetch_add(1, std::memory_order_relaxed);
                        last_reload_success_.store(true, std::memory_order_release);
                    }
                    if (health_checker_) {
                        health_checker_->update_targets(std::move(res->probe_targets));
                    }
                    auto published = std::move(res->new_snap);
                    store_active_snapshot(published);
#ifdef HTTPCCACHE_ENABLE_TLS
                    if (res->from_file) {
                        configure_tls_watcher(published->cfg->server.tls.auto_reload_interval_ms,
                                              res->pre_tls_fp);
                    }
#endif
                    for (auto& w : workers_) {
                        try {
                            w->post(EvReloadSnapshot{.snapshot = published});
                        } catch (const std::exception& ex) {
                            try {
                                log_error("reload", "worker={} snapshot_post_failed={}", w->id(),
                                          ex.what());
                            } catch (...) {
                            }
                        } catch (...) {
                        }
                    }
                    try {
                        if (res->from_file) {
                            log_info("reload",
                                     "applied live_changes={} restart_ignored={} log_level={}",
                                     res->live_changes, res->restart_required.size(),
                                     to_string(published->cfg->server.log_level));
                            if (debug_log_enabled()) {
                                for (const auto& rt : published->cfg->routes) {
                                    log_debug("server",
                                              "route host={} prefix={} upstream={} cache={} "
                                              "strip_prefix={}",
                                              rt.host, rt.prefix, rt.upstream,
                                              rt.cache_enabled ? "on" : "off",
                                              rt.strip_prefix ? "on" : "off");
                                }
                            }
                        } else {
                            log_info("dns", "published refreshed DNS runtime snapshot gen={}",
                                     published->generation);
                        }
                    } catch (...) {
                    }
                }
            } catch (const std::exception& ex) {
                try {
                    log_error("server", "reload apply exception: {}", ex.what());
                } catch (...) {
                }
            } catch (...) {
            }
        }

        if (!reload_in_flight && reload_queued_again) {
            reload_queued_again = false;
            launch_reload(/*from_file=*/true);
        }
    });

    bool stop_requested = false;
    auto tok = main_reactor.add_fd(
        watcher.fd(), EPOLLIN,
        [this, &watcher, &main_reactor, &launch_reload, &stop_requested](uint32_t) {
            while (const auto sig = watcher.read_signal()) {
                if (*sig == SIGHUP) {
                    launch_reload(/*from_file=*/true);
                } else if (*sig == SIGUSR1) {
                    try {
                        log_stats_summary();
                    } catch (...) {
                    }
                } else if (*sig == SIGTERM || *sig == SIGINT) {
                    // V167-HIGH-03: Stop reactor BEFORE logging so OOM in log_info cannot abort drain.
                    stop_requested = true;
                    main_reactor.stop();
                    try {
                        log_info("server", "received signal={} initiating graceful drain", *sig);
                    } catch (...) {
                    }
                    break;
                }
            }
        });
    if (!tok) return std::unexpected(tok.error());

    // V167-HIGH-03: Keep signal loop alive across transient OOM exceptions until SIGTERM/SIGINT.
    while (!stop_requested) {
        try {
            main_reactor.run();
            break;
        } catch (const std::exception& ex) {
            try {
                log_error("server", "signal_loop exception={}", ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
    }
    // #61 HIGH-01 + MED-04: Mark draining and shutting_down FIRST before detaching reactors,
    // then drain workers immediately without blocking behind DNS in reload_thread or DnsRefresher!
    draining_.store(true, std::memory_order_release);
    reload_shared->shutting_down.store(true, std::memory_order_release);
    {
        std::scoped_lock lk(reload_shared->mu);
        reload_shared->reactor_alive = false;
        reload_shared->reactor = nullptr;
    }
    shutdown_gracefully();
    if (reload_thread.joinable()) {
        std::unique_lock lk(reload_shared->mu);
        const bool finished = reload_shared->cv.wait_for(
            lk, std::chrono::milliseconds(250), [&]() { return reload_shared->done; });
        lk.unlock();
        if (finished) {
            reload_thread.join();
        } else {
            try {
                log_warn("server", "reload thread still blocked in DNS on shutdown; detaching");
            } catch (...) {
            }
            reload_thread.detach();
        }
    }
    return {};
}

VoidResult Server::reload_from_file(std::string_view path) {
    auto parsed = config::load_config_file(path);
    if (!parsed) {
        reload_total_.fetch_add(1, std::memory_order_relaxed);
        last_reload_success_.store(false, std::memory_order_release);
        return std::unexpected(parsed.error());
    }
    return reload_from_config(*parsed);
}

VoidResult Server::reload_from_config(const config::Config& candidate) {
    std::scoped_lock apply_lk(reload_apply_mu_);
    reload_total_.fetch_add(1, std::memory_order_relaxed);
    auto base_snap = load_active_snapshot();
    // SEC2-MED-08 + V162-LOW-03: Preserve CLI --log-level override across reload unless the
    // operator edited server.log_level, deferring state mutation until validation & snapshot succeed.
    config::Config adjusted = candidate;
    bool clear_cli_override = false;
    std::optional<LogLevel> next_file_log_level = last_file_log_level_;
    if (cli_log_level_override_.has_value()) {
        if (last_file_log_level_.has_value() &&
            candidate.server.log_level != *last_file_log_level_) {
            clear_cli_override = true;
            next_file_log_level = candidate.server.log_level;
        } else {
            adjusted.server.log_level = *cli_log_level_override_;
        }
    } else {
        next_file_log_level = candidate.server.log_level;
    }

    auto plan = config::merge_for_hot_reload(*base_snap->cfg, adjusted);
    if (!plan) {
        last_reload_success_.store(false, std::memory_order_release);
        return std::unexpected(plan.error());
    }

    for (const auto& field : plan->diff.restart_required) {
        log_warn("reload", "field={} requires restart; keeping active value", field);
    }

    const bool auth_file_changed =
        std::find(plan->diff.restart_required.begin(), plan->diff.restart_required.end(),
                  "admin.auth_token_file") != plan->diff.restart_required.end();
    std::string next_admin_token;
    util::SecureZeroStringGuard next_token_guard{next_admin_token};
    if (!auth_file_changed) {
        next_admin_token = plan->effective->admin.auth_token;
    }
    auto redacted_cfg = make_redacted_runtime_cfg(*plan->effective);

#ifdef HTTPCCACHE_ENABLE_TLS
    // v2.2.1 (#126 #4): Compute TLS files fingerprint BEFORE build_runtime_snapshot().
    const auto pre_tls_fp = compute_tls_files_fingerprint(*redacted_cfg);
#endif

    auto new_snap = build_runtime_snapshot(
        redacted_cfg, base_snap.get(),
        resolve_server_alpn(*redacted_cfg, tls_alpn_protocols_));
    if (!new_snap) {
        last_reload_success_.store(false, std::memory_order_release);
        return std::unexpected(new_snap.error());
    }

    // V166-LOW-02: Build probe targets before mutating logger/cache live state.
    std::vector<upstream::ProbeTarget> probe_targets;
    if (health_checker_) {
        probe_targets = build_probe_targets(**new_snap);
    }

    if (clear_cli_override) {
        cli_log_level_override_.reset();
    }
    last_file_log_level_ = next_file_log_level;

    Logger::instance().set_level(redacted_cfg->server.log_level);
    cache_mgr_->apply_live_config(redacted_cfg->cache);
    if (admin_server_) {
        admin_server_->update_readiness_policy(redacted_cfg->admin.readiness_policy);
        if (!auth_file_changed) {
            admin_server_->update_auth_token(next_admin_token);
        }
#ifdef HTTPCCACHE_ENABLE_TLS
        if ((*new_snap)->admin_tls_ctx) {
            admin_server_->update_tls_context((*new_snap)->admin_tls_ctx);
        }
#endif
    }
    if (dns_refresher_) {
        dns_refresher_->update_config(redacted_cfg, extract_dns_baselines(**new_snap));
    }
    if (health_checker_) {
        health_checker_->update_targets(std::move(probe_targets));
    }

    auto published = std::move(*new_snap);
    store_active_snapshot(published);
    last_reload_success_.store(true, std::memory_order_release);
#ifdef HTTPCCACHE_ENABLE_TLS
    configure_tls_watcher(published->cfg->server.tls.auto_reload_interval_ms, pre_tls_fp);
#endif
    for (auto& w : workers_) {
        w->post(EvReloadSnapshot{.snapshot = published});
    }

    log_info("reload", "applied live_changes={} restart_ignored={} log_level={}",
             plan->diff.live_changes.size(), plan->diff.restart_required.size(),
             to_string(plan->effective->server.log_level));
    if (Logger::instance().should_log(LogLevel::Debug)) {
        for (const auto& rt : plan->effective->routes) {
            log_debug("server", "route host={} prefix={} upstream={} cache={} strip_prefix={}",
                      rt.host, rt.prefix, rt.upstream, rt.cache_enabled ? "on" : "off",
                      rt.strip_prefix ? "on" : "off");
        }
    }
    return {};
}

void Server::shutdown_gracefully() {
    if (!started_ || stopped_) return;
    stopped_ = true;

    // 1. Mark draining FIRST so AdminServer /readyz serves 503 and callbacks reject new refreshes!
    draining_.store(true, std::memory_order_release);

    // 2. Fence out future DnsRefresher callbacks without blocking behind ::getaddrinfo(),
    //    signal DnsRefresher stop non-blockingly, and stop HealthChecker.
    if (dns_bridge_) {
        {
            std::scoped_lock lk(dns_bridge_->mu);
            dns_bridge_->shutting_down = true;
            dns_bridge_->server = nullptr;
        }
        std::scoped_lock cb_lk(dns_bridge_->callback_mu);
    }
    if (dns_refresher_) {
        dns_refresher_->request_stop();
    }
#ifdef HTTPCCACHE_ENABLE_TLS
    stop_tls_watcher();
#endif
    if (health_checker_) {
        health_checker_->stop();
    }

    // 3. Broadcast graceful drain with configured deadline to all workers immediately (0-alloc).
    auto snap_now = load_active_snapshot();
    const MonotonicNs deadline =
        SystemClock::instance().now_mono().time_since_epoch().count() +
        snap_now->cfg->server.shutdown_grace.count() * 1'000'000LL;
    for (auto& w : workers_) {
        w->request_drain(deadline);
    }

    // 4. Join all Worker threads (AdminServer stays alive serving /readyz 503 during drain).
    for (auto& w : workers_) {
        w->join();
    }

    // 5. Stop AdminServer AFTER workers join and BEFORE shutting down CacheManager / workers_.
    if (admin_server_) {
        admin_server_->stop();
    }

    // 6. SEC-03: shut down CacheManager/L2DiskCache BEFORE destroying Worker objects so
    //    any in-flight L2 reader callback posting EvDiskReadDone never hits freed Worker memory!
    if (cache_mgr_) {
        cache_mgr_->shutdown();
    }

    // 7. Destroy Worker instances now that all background threads have joined.
    workers_.clear();

    // 8. #61 HIGH-01: Bounded 250ms join/detach of DnsRefresher AFTER workers have drained cleanly.
    if (dns_refresher_) {
        if (!dns_refresher_->stop(std::chrono::milliseconds(250))) {
            try {
                log_warn("server", "dns refresher still blocked in DNS on shutdown; detached");
            } catch (...) {
            }
        }
    }

    try {
        log_stats_summary();
    } catch (...) {
    }
    Logger::instance().flush();
}

StatsSnapshot Server::stats_snapshot() const noexcept {
    StatsSnapshot out = StatsSnapshot::aggregate(worker_stats_);
    out.purge_requests += admin_purge_stats_.purge_requests.load(std::memory_order_relaxed);
    out.purge_evictions += admin_purge_stats_.purge_evictions.load(std::memory_order_relaxed);
    return out;
}

void Server::log_stats_summary() const {
    const StatsSnapshot snap = stats_snapshot();
    log_info("stats", "{}", snap.format_logfmt());
}

#ifdef HTTPCCACHE_ENABLE_TLS
void Server::configure_tls_watcher(uint32_t interval_ms, std::optional<TlsFilesDigest> baseline) {
    {
        std::scoped_lock lk(tls_watch_mu_);
        tls_watch_interval_ms_ = interval_ms;
        if (baseline) {
            tls_watch_baseline_ = *baseline;
        }
        if (interval_ms > 0 && !tls_watch_stop_ && !tls_watch_thread_.joinable() &&
            !draining_.load(std::memory_order_acquire)) {
            try {
                tls_watch_thread_ = std::thread([this]() { tls_watch_loop(); });
            } catch (const std::exception& ex) {
                log_warn("tls_watch", "failed to spawn TLS watcher thread: {}", ex.what());
            } catch (...) {
                log_warn("tls_watch", "failed to spawn TLS watcher thread");
            }
        }
    }
    tls_watch_cv_.notify_all();
}

void Server::stop_tls_watcher() noexcept {
    std::thread to_join;
    {
        std::scoped_lock lk(tls_watch_mu_);
        tls_watch_stop_ = true;
        to_join = std::move(tls_watch_thread_);
    }
    tls_watch_cv_.notify_all();
    if (to_join.joinable()) {
        try {
            to_join.join();
        } catch (...) {
        }
    }
}

void Server::tls_watch_loop() {
    TlsWatchStatCache stat_cache;
    for (;;) {
        uint32_t interval_ms = 0;
        std::optional<TlsFilesDigest> baseline;
        {
            std::unique_lock lk(tls_watch_mu_);
            if (tls_watch_stop_) {
                break;
            }
            if (tls_watch_interval_ms_ == 0) {
                stat_cache.clear();
                tls_watch_cv_.wait(lk, [&]() {
                    return tls_watch_stop_ || tls_watch_interval_ms_ > 0;
                });
                continue;
            }
            interval_ms = tls_watch_interval_ms_;
            const bool woken = tls_watch_cv_.wait_for(
                lk, std::chrono::milliseconds(interval_ms), [&]() {
                    return tls_watch_stop_ || tls_watch_interval_ms_ != interval_ms;
                });
            if (tls_watch_stop_) {
                break;
            }
            if (woken) {
                continue;
            }
            baseline = tls_watch_baseline_;
        }

        if (draining_.load(std::memory_order_acquire)) {
            break;
        }

        auto snap_now = load_active_snapshot();
        if (!snap_now || !snap_now->cfg) {
            continue;
        }

        const auto current_fp =
            compute_tls_files_fingerprint(*snap_now->cfg, snap_now->generation, &stat_cache);
        if (!current_fp) {
            try {
                log_warn("tls_watch",
                         "configured TLS file transiently unreadable or invalid; keeping active snapshot");
            } catch (...) {
            }
            continue;
        }
        if (baseline && *current_fp == *baseline) {
            continue;
        }
        try {
            reload_tls_files_sync();
            stat_cache.clear();
        } catch (const std::exception& ex) {
            stat_cache.clear();
            try {
                log_warn("tls_watch", "automatic TLS reload exception: {}", ex.what());
            } catch (...) {
            }
        } catch (...) {
            stat_cache.clear();
        }
    }
}

void Server::reload_tls_files_sync() {
    if (draining_.load(std::memory_order_acquire)) {
        return;
    }
    std::scoped_lock apply_lk(reload_apply_mu_);
    if (draining_.load(std::memory_order_acquire)) {
        return;
    }
    auto base_snap = load_active_snapshot();
    if (!base_snap || !base_snap->cfg) {
        return;
    }
    // v2.2.1 (#126 #4): Recompute fingerprint AFTER acquiring reload_apply_mu_ and loading
    // base_snap (and BEFORE build_runtime_snapshot()) so SIGHUP races cannot poison baseline_.
    const auto fresh_fp = compute_tls_files_fingerprint(*base_snap->cfg);
    if (!fresh_fp) {
        if (!draining_.load(std::memory_order_acquire)) {
            last_reload_success_.store(false, std::memory_order_release);
            log_warn("tls_watch",
                     "configured TLS file unreadable during reload; keeping active snapshot");
        }
        return;
    }
    {
        std::scoped_lock wlk(tls_watch_mu_);
        if (tls_watch_stop_) {
            return;
        }
        if (tls_watch_baseline_ && *tls_watch_baseline_ == *fresh_fp) {
            return;
        }
    }

    const auto pre_resolved = extract_dns_baselines(*base_snap);
    SnapshotBuildOptions opts;
    opts.pre_resolved = &pre_resolved;
    opts.allow_prev_dns_fallback = true;
    opts.reuse_prev_tls = false;
    opts.cancel_flag = &draining_;

    auto new_snap = build_runtime_snapshot(
        base_snap->cfg, base_snap.get(),
        resolve_server_alpn(*base_snap->cfg, tls_alpn_protocols_), opts);
    if (!new_snap) {
        if (!draining_.load(std::memory_order_acquire)) {
            last_reload_success_.store(false, std::memory_order_release);
            log_warn("tls_watch",
                     "automatic TLS reload failed (keeping active snapshot, will retry): {}",
                     new_snap.error().format());
        }
        return;
    }

    std::vector<upstream::ProbeTarget> probe_targets;
    if (health_checker_) {
        probe_targets = build_probe_targets(**new_snap);
    }
    if (health_checker_) {
        health_checker_->update_targets(std::move(probe_targets));
    }

    auto published = std::move(*new_snap);
    if (admin_server_ && published->admin_tls_ctx) {
        admin_server_->update_tls_context(published->admin_tls_ctx);
    }
    store_active_snapshot(published);
    reload_total_.fetch_add(1, std::memory_order_relaxed);
    last_reload_success_.store(true, std::memory_order_release);
    {
        std::scoped_lock wlk(tls_watch_mu_);
        tls_watch_baseline_ = *fresh_fp;
    }
    for (auto& w : workers_) {
        try {
            w->post(EvReloadSnapshot{.snapshot = published});
        } catch (...) {
        }
    }
    log_info("tls_watch", "automatically reloaded TLS certificates gen={}", published->generation);
}
#endif

} // namespace httpccache::proxy
