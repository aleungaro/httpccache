#include "test_framework.hpp"

#include "config/config.hpp"
#include "config/reloader.hpp"
#include "config/toml_parser.hpp"
#include "config/units.hpp"
#include "util/secret_file.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <unistd.h>

using namespace httpccache;
using namespace httpccache::config;

namespace {

constexpr std::string_view kMinimalValidConfig = R"toml(
[server]
listen = "127.0.0.1:8080"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml";

bool contains_str(const std::vector<std::string>& v, std::string_view needle) {
    return std::find(v.begin(), v.end(), needle) != v.end();
}

} // namespace

TEST(TomlParser, TablesArraysEscapesCommentsAndCrlf) {
    constexpr std::string_view doc =
        "# top comment\r\n"
        "[server]\r\n"
        "listen = \"127.0.0.1:8080\" # inline comment\r\n"
        "workers = 1_2\r\n"
        "reuseport = true\r\n"
        "literal = 'raw\\path\\no\\escape'\r\n"
        "escaped = \"line1\\n\\t\\\"ok\\\"\\\\\"\r\n"
        "neg = -42\r\n"
        "arr = [\r\n"
        "  \"a\", # comment in array\r\n"
        "  \"b\",\r\n"
        "]\r\n"
        "\r\n"
        "[cache.l1]\r\n"
        "shards = 64\r\n"
        "\r\n"
        "[[upstreams]]\r\n"
        "name = \"u1\"\r\n"
        "[[upstreams]]\r\n"
        "name = \"u2\"\r\n";

    auto parsed = parse_toml(doc);
    ASSERT_OK(parsed);

    const auto* srv = parsed->find_table("server");
    ASSERT_TRUE(srv != nullptr);
    const auto* v_listen = srv->find_value("listen");
    const auto* v_workers = srv->find_value("workers");
    const auto* v_reuse = srv->find_value("reuseport");
    const auto* v_lit = srv->find_value("literal");
    const auto* v_esc = srv->find_value("escaped");
    const auto* v_neg = srv->find_value("neg");
    const auto* v_arr = srv->find_value("arr");
    ASSERT_TRUE(v_listen && v_workers && v_reuse && v_lit && v_esc && v_neg && v_arr);

    EXPECT_EQ(v_listen->as_string(), "127.0.0.1:8080");
    EXPECT_EQ(v_workers->as_int(), 12);
    EXPECT_EQ(v_reuse->as_bool(), true);
    EXPECT_EQ(v_lit->as_string(), "raw\\path\\no\\escape");
    EXPECT_EQ(v_esc->as_string(), "line1\n\t\"ok\"\\");
    EXPECT_EQ(v_neg->as_int(), -42);

    const auto& arr = v_arr->as_array();
    ASSERT_EQ(arr.size(), 2u);
    EXPECT_EQ(arr[0].as_string(), "a");
    EXPECT_EQ(arr[1].as_string(), "b");

    const auto* cache = parsed->find_table("cache");
    ASSERT_TRUE(cache != nullptr);
    const auto* l1 = cache->find_table("l1");
    ASSERT_TRUE(l1 != nullptr);
    const auto* v_shards = l1->find_value("shards");
    ASSERT_TRUE(v_shards != nullptr);
    EXPECT_EQ(v_shards->as_int(), 64);

    const auto* ups = parsed->find_array_of_tables("upstreams");
    ASSERT_TRUE(ups != nullptr);
    ASSERT_EQ(ups->size(), 2u);
    const auto* u0 = (*ups)[0].find_value("name");
    const auto* u1 = (*ups)[1].find_value("name");
    ASSERT_TRUE(u0 != nullptr && u1 != nullptr);
    EXPECT_EQ(u0->as_string(), "u1");
    EXPECT_EQ(u1->as_string(), "u2");
}

TEST(TomlParser, ErrorsReportLineAndColumn) {
    // Duplicate key
    auto dup_key = parse_toml("[server]\na = 1\na = 2\n");
    ASSERT_ERR(dup_key);
    EXPECT_EQ(dup_key.error().line, 3u);

    // Duplicate table
    auto dup_tbl = parse_toml("[server]\na = 1\n[server]\nb = 2\n");
    ASSERT_ERR(dup_tbl);
    EXPECT_EQ(dup_tbl.error().line, 3u);

    // Mixed array types
    auto mixed = parse_toml("a = [1, \"two\"]\n");
    ASSERT_ERR(mixed);
    EXPECT_EQ(mixed.error().line, 1u);

    // Unterminated string
    auto unterm = parse_toml("a = \"hello\n");
    ASSERT_ERR(unterm);
    EXPECT_EQ(unterm.error().line, 1u);

    // Integer overflow & invalid underscores & leading zeros
    EXPECT_ERR(parse_toml("a = 999999999999999999999999\n"));
    EXPECT_ERR(parse_toml("a = 1__0\n"));
    EXPECT_ERR(parse_toml("a = 10_\n"));
    EXPECT_ERR(parse_toml("a = 01\n"));
    EXPECT_ERR(parse_toml("a = 1.5\n"));

    // Table vs array-of-tables conflict
    EXPECT_ERR(parse_toml("[upstreams]\nname = \"a\"\n[[upstreams]]\nname = \"b\"\n"));
}

TEST(Units, ByteSizeDurationCidrAndEndpoint) {
    // Byte sizes
    EXPECT_EQ(*parse_byte_size("0"), 0ULL);
    EXPECT_EQ(*parse_byte_size("512B"), 512ULL);
    EXPECT_EQ(*parse_byte_size("64KiB"), 64ULL * 1024);
    EXPECT_EQ(*parse_byte_size("10KB"), 10'000ULL);
    EXPECT_EQ(*parse_byte_size("4MiB"), 4ULL * 1024 * 1024);
    EXPECT_EQ(*parse_byte_size("2GiB"), 2ULL * 1024 * 1024 * 1024);
    EXPECT_ERR(parse_byte_size(""));
    EXPECT_ERR(parse_byte_size("-5MiB"));
    EXPECT_ERR(parse_byte_size("10XiB"));
    EXPECT_ERR(parse_byte_size("99999999TiB")); // overflow

    // Durations
    EXPECT_EQ(parse_duration_ms("250ms")->count(), 250);
    EXPECT_EQ(parse_duration_ms("15s")->count(), 15'000);
    EXPECT_EQ(parse_duration_ms("5m")->count(), 300'000);
    EXPECT_EQ(parse_duration_ms("2h")->count(), 7'200'000);
    EXPECT_ERR(parse_duration_ms(""));
    EXPECT_ERR(parse_duration_ms("10"));
    EXPECT_ERR(parse_duration_ms("10d"));
    EXPECT_ERR(parse_duration_ms("999999999999999h")); // overflow

    // CIDR IPv4 & IPv6
    auto v4 = parse_cidr("10.20.0.5/16");
    ASSERT_OK(v4);
    EXPECT_FALSE(v4->is_ipv6);
    EXPECT_TRUE(v4->matches_ip("10.20.99.1"));
    EXPECT_FALSE(v4->matches_ip("10.21.0.1"));
    EXPECT_FALSE(v4->matches_ip("::1"));

    auto v4_host = parse_cidr("127.0.0.1");
    ASSERT_OK(v4_host);
    EXPECT_EQ(v4_host->prefix_len, 32u);
    EXPECT_TRUE(v4_host->matches_ip("127.0.0.1"));
    EXPECT_FALSE(v4_host->matches_ip("127.0.0.2"));
    // SEC2-HIGH-09: Dual-stack IPv4-mapped IPv6 peer strings match IPv4 CIDRs!
    EXPECT_TRUE(v4_host->matches_ip("::ffff:127.0.0.1"));
    EXPECT_FALSE(v4_host->matches_ip("::ffff:127.0.0.2"));
    EXPECT_TRUE(v4->matches_ip("::ffff:10.20.9.8"));
    EXPECT_FALSE(v4->matches_ip("::ffff:10.21.0.1"));
    EXPECT_FALSE(v4->matches_ip("::ffff:192.168.1.1"));

    // SEC3-INFO-02: IPv4-mapped IPv6 CIDR normalizes to IPv4 and matches plain IPv4 peers too.
    auto v4_mapped_cidr = parse_cidr("::ffff:127.0.0.1/128");
    ASSERT_OK(v4_mapped_cidr);
    EXPECT_FALSE(v4_mapped_cidr->is_ipv6);
    EXPECT_TRUE(v4_mapped_cidr->matches_ip("127.0.0.1"));
    EXPECT_TRUE(v4_mapped_cidr->matches_ip("::ffff:127.0.0.1"));
    EXPECT_FALSE(v4_mapped_cidr->matches_ip("127.0.0.2"));

    auto v6 = parse_cidr("2001:db8::1/32");
    ASSERT_OK(v6);
    EXPECT_TRUE(v6->is_ipv6);
    EXPECT_TRUE(v6->matches_ip("2001:db8:abcd::9"));
    EXPECT_FALSE(v6->matches_ip("2001:db9::1"));

    EXPECT_ERR(parse_cidr("10.0.0.1/33"));
    EXPECT_ERR(parse_cidr("::1/129"));
    EXPECT_ERR(parse_cidr("not-an-ip/24"));

    // Endpoints
    auto ep1 = parse_endpoint("Example.COM:8080");
    ASSERT_OK(ep1);
    EXPECT_EQ(ep1->host, "example.com");
    EXPECT_EQ(ep1->port, 8080u);
    EXPECT_EQ(ep1->to_string(), "example.com:8080");

    auto ep6 = parse_endpoint("[::1]:8081");
    ASSERT_OK(ep6);
    EXPECT_EQ(ep6->host, "::1");
    EXPECT_EQ(ep6->port, 8081u);
    EXPECT_EQ(ep6->to_string(), "[::1]:8081");

    EXPECT_ERR(parse_endpoint("127.0.0.1:0", /*allow_zero_port=*/false));
    EXPECT_OK(parse_endpoint("127.0.0.1:0", /*allow_zero_port=*/true));
    EXPECT_ERR(parse_endpoint("127.0.0.1:70000"));
    EXPECT_ERR(parse_endpoint("127.0.0.1"));
    EXPECT_ERR(parse_endpoint("bad host:80"));
}

TEST(Config, LoadExampleConfigFile) {
    const std::string example_path =
        std::string(HTTPCCACHE_SOURCE_DIR) + "/config/httpccache.example.toml";
    auto cfg = load_config_file(example_path);
    ASSERT_OK(cfg);

    EXPECT_EQ(cfg->server.listen.host, "0.0.0.0");
    EXPECT_EQ(cfg->server.listen.port, 8080u);
    EXPECT_EQ(cfg->server.log_level, LogLevel::Info);
    EXPECT_TRUE(cfg->cache.l0.enabled);
    EXPECT_EQ(cfg->cache.l0.max_bytes_per_worker, 4ULL * 1024 * 1024);
    EXPECT_EQ(cfg->cache.l0.max_object_bytes, 64ULL * 1024);
    EXPECT_EQ(cfg->cache.l1.max_bytes, 512ULL * 1024 * 1024);
    EXPECT_EQ(cfg->cache.l1.shards, 64u);
    EXPECT_FALSE(cfg->cache.l2.enabled);
    ASSERT_EQ(cfg->upstreams.size(), 2u);
    EXPECT_EQ(cfg->upstreams[0].name, "api_origin");
    EXPECT_EQ(cfg->upstreams[0].servers.size(), 2u);
    EXPECT_EQ(cfg->upstreams[0].balancer, BalancerPolicy::P2cEwma);
    EXPECT_EQ(cfg->upstreams[1].balancer, BalancerPolicy::RoundRobin);
    ASSERT_EQ(cfg->routes.size(), 2u);
    EXPECT_EQ(cfg->routes[0].prefix, "/static/");
}

TEST(Config, StrictUnknownKeyAndSemanticValidation) {
    // Unknown key fails with line:col
    auto unknown_key = parse_config_string(std::string(kMinimalValidConfig) + "\n[limits]\nbogus = 1\n");
    ASSERT_ERR(unknown_key);
    EXPECT_GT(unknown_key.error().line, 0u);

    // Unknown top-level table
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) + "\n[metrics]\nenabled = true\n"));

    // Route referencing missing upstream
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "a"
servers = ["127.0.0.1:8001"]
[[routes]]
host = "*"
prefix = "/"
upstream = "missing"
)toml"));

    // Duplicate upstream name
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "dup"
servers = ["127.0.0.1:8001"]
[[upstreams]]
name = "dup"
servers = ["127.0.0.1:8002"]
[[routes]]
host = "*"
prefix = "/"
upstream = "dup"
)toml"));

    // SEC2-LOW-01: Upper bounds & !reuseport with workers > 1 rejected in validate_config()
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) + "\n[server]\nworkers = 2000\n"));
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) + "\n[server]\nworkers = 2\nreuseport = false\n"));
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) + "\n[limits]\nmax_header_bytes = \"128KiB\"\n"));

    // Non-power-of-2 L1 shards
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) + "\n[cache.l1]\nshards = 12\n"));

    // max_object_bytes exceeding shard_budget / 4
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache]\nmax_object_bytes = \"4MiB\"\n"
                                   "[cache.l1]\nmax_bytes = \"512MiB\"\nshards = 64\n"));

    // L2 ring log needs at least 2 segments
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\nenabled = true\nmax_bytes = \"64MiB\"\n"
                                   "segment_size = \"64MiB\"\n"));

    // Invalid default_scheme and via_pseudonym
    EXPECT_ERR(parse_config_string(R"toml(
[server]
default_scheme = "ftp"
[[upstreams]]
name = "a"
servers = ["127.0.0.1:8001"]
[[routes]]
host = "*"
prefix = "/"
upstream = "a"
)toml"));
    EXPECT_ERR(parse_config_string(R"toml(
[server]
via_pseudonym = "bad space"
[[upstreams]]
name = "a"
servers = ["127.0.0.1:8001"]
[[routes]]
host = "*"
prefix = "/"
upstream = "a"
)toml"));
}

TEST(Reloader, LiveVsRestartOnlyDiffAndMerge) {
    auto active = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(active);

    constexpr std::string_view kCandidateToml = R"toml(
[server]
listen = "0.0.0.0:9999"
workers = 8
log_level = "debug"

[cache]
cache_status_header = false
max_object_bytes = "1MiB"

[cache.l0]
max_bytes_per_worker = "8MiB"

[cache.l1]
max_bytes = "256MiB"
shards = 32

[cache.l2]
enabled = true
max_bytes = "256MiB"
segment_size = "64MiB"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000", "127.0.0.1:9001"]

[[routes]]
host = "example.com"
prefix = "/api"
upstream = "app"
)toml";

    auto candidate = parse_config_string(kCandidateToml);
    ASSERT_OK(candidate);

    auto plan_res = merge_for_hot_reload(*active, *candidate);
    ASSERT_OK(plan_res);
    const ReloadPlan& plan = *plan_res;

    // Restart-required fields detected and preserved from active
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "server.listen"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "server.workers"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "cache.l0"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "cache.l1.shards"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "cache.l2"));

    EXPECT_EQ(plan.effective->server.listen, active->server.listen);
    EXPECT_EQ(plan.effective->server.workers, active->server.workers);
    EXPECT_EQ(plan.effective->cache.l0, active->cache.l0);
    EXPECT_EQ(plan.effective->cache.l1.shards, active->cache.l1.shards);
    EXPECT_EQ(plan.effective->cache.l2, active->cache.l2);

    // Live-reloadable fields detected and applied from candidate
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "server.log_level"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "cache.policy"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "cache.l1.max_bytes"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "upstreams"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "routes"));

    EXPECT_EQ(plan.effective->server.log_level, LogLevel::Debug);
    EXPECT_FALSE(plan.effective->cache.cache_status_header);
    EXPECT_EQ(plan.effective->cache.l1.max_bytes, 256ULL * 1024 * 1024);
    ASSERT_EQ(plan.effective->upstreams[0].servers.size(), 2u);
    EXPECT_EQ(plan.effective->routes[0].host, "example.com");

    // Merged cross-field invariant check: candidate lowers l1.max_bytes to 256MiB and
    // l1.shards to 32 (keeping default max_object_bytes=2MiB), which would fail when
    // merged with active's preserved shards=64 (shard_budget/4 == 1MiB < 2MiB).
    auto unsafe_candidate = parse_config_string(std::string(kMinimalValidConfig) +
                                                "\n[cache.l1]\nmax_bytes = \"256MiB\"\nshards = 32\n");
    ASSERT_OK(unsafe_candidate);
    EXPECT_ERR(merge_for_hot_reload(*active, *unsafe_candidate));

    // SEC3-LOW-02: Unsigned uint64_t overflow on max_request_line_bytes + max_header_bytes rejected.
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[limits]\nmax_request_line_bytes = \"18446744073709551000B\"\n"
                                   "max_header_bytes = \"1000B\"\n"));

    // PERF3-H7: server.cpu_affinity parses cleanly and is restart-required on hot reload.
    auto aff_cfg = parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"
cpu_affinity = false

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml");
    ASSERT_OK(aff_cfg);
    EXPECT_FALSE(aff_cfg->server.cpu_affinity);
    auto aff_plan = merge_for_hot_reload(*active, *aff_cfg);
    ASSERT_OK(aff_plan);
    EXPECT_TRUE(contains_str(aff_plan->diff.restart_required, "server.cpu_affinity"));
}

TEST(Config, StrictAuthorityValidationAndWildcardAllowedHosts) {
    // CONF-MED-09: Reject leading-zero ports & invalid IPv6 brackets that fail parser normalization.
    const char* bad_hosts[] = {
        "example.com:080",
        "[::1]:08080",
        "[:::::]",
        "[1.2.3.4]",
        "[::1::2]",
    };
    for (const char* bh : bad_hosts) {
        const std::string toml = std::string(
            "[server]\nlisten = \"127.0.0.1:8080\"\nallowed_hosts = [\"") + bh +
            "\"]\n[[upstreams]]\nname = \"app\"\nservers = [\"127.0.0.1:9000\"]\n"
            "[[routes]]\nhost = \"*\"\nprefix = \"/\"\nupstream = \"app\"\n";
        EXPECT_ERR(parse_config_string(toml));
    }

    // Bare "*" in allowed_hosts must still be rejected; "*.example.com" & "*.example.com." accepted.
    EXPECT_ERR(parse_config_string(
        "[server]\nlisten = \"127.0.0.1:8080\"\nallowed_hosts = [\"*\"]\n"
        "[[upstreams]]\nname = \"app\"\nservers = [\"127.0.0.1:9000\"]\n"
        "[[routes]]\nhost = \"*\"\nprefix = \"/\"\nupstream = \"app\"\n"));

    auto ok_wc = parse_config_string(
        "[server]\nlisten = \"127.0.0.1:8080\"\n"
        "allowed_hosts = [\"*.example.com\", \"*.my_corp.local.\", \"[::1]:8080\"]\n"
        "[[upstreams]]\nname = \"app\"\nservers = [\"127.0.0.1:9000\"]\n"
        "[[routes]]\nhost = \"*.my_corp.local\"\nprefix = \"/\"\nupstream = \"app\"\n");
    ASSERT_OK(ok_wc);

    // V161-LOW-02 + V162-LOW-02: Programmatic embedded NUL rejected in IPv6 hosts & CIDR parsing/matching.
    Config bad_nul = *ok_wc;
    bad_nul.server.allowed_hosts.push_back(std::string("[::1\0junk]", 10));
    EXPECT_ERR(validate_config(bad_nul));
    EXPECT_ERR(parse_cidr(std::string_view("127.0.0.1\0junk/32", 17)));
    auto valid_cidr = parse_cidr("127.0.0.1/32");
    ASSERT_OK(valid_cidr);
    EXPECT_FALSE(valid_cidr->matches_ip(std::string_view("127.0.0.1\0junk", 14)));
}

TEST(Config, V170FieldsDefaultsAndParsing) {
    // Verify v1.7.0 defaults on minimal config.
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_FALSE(def_cfg->admin.enabled);
    EXPECT_EQ(def_cfg->admin.listen.host, "127.0.0.1");
    EXPECT_EQ(def_cfg->admin.listen.port, 9090u);
    EXPECT_EQ(def_cfg->admin.auth_token, "");
    EXPECT_TRUE(def_cfg->cache.stale_while_revalidate_enabled);
    EXPECT_TRUE(def_cfg->cache.stale_if_error_enabled);
    EXPECT_EQ(def_cfg->cache.max_tags_per_object, 32u);
    EXPECT_EQ(def_cfg->cache.max_tag_length, 128u);
    EXPECT_EQ(def_cfg->cache.l2.dir_mode, 0700u);
    EXPECT_EQ(def_cfg->upstreams[0].dns_refresh_interval.count(), 30'000);
    EXPECT_FALSE(def_cfg->routes[0].default_ttl.has_value());
    EXPECT_FALSE(def_cfg->routes[0].min_ttl.has_value());
    EXPECT_FALSE(def_cfg->routes[0].max_ttl.has_value());

    // Parse all v1.7.0 TOML fields explicitly.
    constexpr std::string_view kV170Config = R"toml(
[server]
listen = "127.0.0.1:8080"

[admin]
enabled = true
listen = "[::1]:9191"
auth_token = "tok-secret-123"

[cache]
stale_while_revalidate_enabled = false
stale_if_error_enabled = false
max_tags_per_object = 64
max_tag_length = 256

[cache.l2]
enabled = false
dir_mode = "0750"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
dns_refresh_interval = "15s"

[[upstreams]]
name = "static_origin"
servers = ["127.0.0.1:9001"]
dns_refresh_interval = 0

[[routes]]
host = "*"
prefix = "/api"
upstream = "app"
default_ttl = "60s"
min_ttl = "5s"
max_ttl = "10m"

[[routes]]
host = "*"
prefix = "/"
upstream = "static_origin"
min_ttl = "0s"
max_ttl = "0s"
)toml";

    auto cfg = parse_config_string(kV170Config);
    ASSERT_OK(cfg);
    EXPECT_TRUE(cfg->admin.enabled);
    EXPECT_EQ(cfg->admin.listen.host, "::1");
    EXPECT_EQ(cfg->admin.listen.port, 9191u);
    EXPECT_EQ(cfg->admin.auth_token, "tok-secret-123");
    EXPECT_FALSE(cfg->cache.stale_while_revalidate_enabled);
    EXPECT_FALSE(cfg->cache.stale_if_error_enabled);
    EXPECT_EQ(cfg->cache.max_tags_per_object, 64u);
    EXPECT_EQ(cfg->cache.max_tag_length, 256u);
    EXPECT_EQ(cfg->cache.l2.dir_mode, 0750u);
    ASSERT_EQ(cfg->upstreams.size(), 2u);
    EXPECT_EQ(cfg->upstreams[0].dns_refresh_interval.count(), 15'000);
    EXPECT_EQ(cfg->upstreams[1].dns_refresh_interval.count(), 0);
    ASSERT_EQ(cfg->routes.size(), 2u);
    ASSERT_TRUE(cfg->routes[0].default_ttl.has_value());
    ASSERT_TRUE(cfg->routes[0].min_ttl.has_value());
    ASSERT_TRUE(cfg->routes[0].max_ttl.has_value());
    EXPECT_EQ(cfg->routes[0].default_ttl->count(), 60'000);
    EXPECT_EQ(cfg->routes[0].min_ttl->count(), 5'000);
    EXPECT_EQ(cfg->routes[0].max_ttl->count(), 600'000);
    ASSERT_TRUE(cfg->routes[1].min_ttl.has_value());
    ASSERT_TRUE(cfg->routes[1].max_ttl.has_value());
    EXPECT_EQ(cfg->routes[1].min_ttl->count(), 0);
    EXPECT_EQ(cfg->routes[1].max_ttl->count(), 0);

    // Valid dir_mode forms: "0770", "0o750", and integer 488 (== 0750).
    auto mode_770 = parse_config_string(std::string(kMinimalValidConfig) +
                                        "\n[cache.l2]\ndir_mode = \"0770\"\n");
    ASSERT_OK(mode_770);
    EXPECT_EQ(mode_770->cache.l2.dir_mode, 0770u);

    auto mode_0o = parse_config_string(std::string(kMinimalValidConfig) +
                                       "\n[cache.l2]\ndir_mode = \"0o750\"\n");
    ASSERT_OK(mode_0o);
    EXPECT_EQ(mode_0o->cache.l2.dir_mode, 0750u);

    auto mode_int = parse_config_string(std::string(kMinimalValidConfig) +
                                        "\n[cache.l2]\ndir_mode = 488\n");
    ASSERT_OK(mode_int);
    EXPECT_EQ(mode_int->cache.l2.dir_mode, 0750u);

    // dns_refresh_interval = "0s" also disables refresh cleanly.
    auto dns_zero_str = parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
dns_refresh_interval = "0s"
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml");
    ASSERT_OK(dns_zero_str);
    EXPECT_EQ(dns_zero_str->upstreams[0].dns_refresh_interval.count(), 0);
}

TEST(Config, V170ValidationRejectsInvalidValues) {
    // Reject world-accessible or unsupported dir_mode values.
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\ndir_mode = \"0755\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\ndir_mode = \"0777\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\ndir_mode = \"0701\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\ndir_mode = \"0644\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\ndir_mode = \"0800\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\ndir_mode = 493\n")); // 0755 decimal

    // Reject min_ttl > max_ttl on routes.
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
min_ttl = "60s"
max_ttl = "30s"
)toml"));

    // Reject programmatic negative TTLs and negative dns_refresh_interval.
    auto base = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(base);
    {
        Config bad = *base;
        bad.routes[0].default_ttl = std::chrono::milliseconds{-1};
        EXPECT_ERR(validate_config(bad));
    }
    {
        Config bad = *base;
        bad.routes[0].min_ttl = std::chrono::milliseconds{-100};
        EXPECT_ERR(validate_config(bad));
    }
    {
        Config bad = *base;
        bad.upstreams[0].dns_refresh_interval = std::chrono::milliseconds{-1};
        EXPECT_ERR(validate_config(bad));
    }
    // #61 LOW-03: Positive dns_refresh_interval must be >= 100ms (0 disables refresh).
    {
        Config bad = *base;
        bad.upstreams[0].dns_refresh_interval = std::chrono::milliseconds{1};
        EXPECT_ERR(validate_config(bad));
        bad.upstreams[0].dns_refresh_interval = std::chrono::milliseconds{99};
        EXPECT_ERR(validate_config(bad));
        bad.upstreams[0].dns_refresh_interval = std::chrono::milliseconds{100};
        EXPECT_OK(validate_config(bad));
    }
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
dns_refresh_interval = "50ms"
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml"));
    {
        Config bad = *base;
        bad.admin.auth_token = "bad\r\ntoken";
        EXPECT_ERR(validate_config(bad));
    }

    // Reject out-of-range tag caps.
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache]\nmax_tags_per_object = 0\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache]\nmax_tags_per_object = 2048\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache]\nmax_tag_length = 0\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache]\nmax_tag_length = 2048\n"));

    // Reject unknown keys and bad endpoints in [admin].
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[admin]\nunknown = true\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[admin]\nlisten = \"127.0.0.1\"\n"));
}

TEST(Reloader, V170HotReloadDiffAndMerge) {
    auto active = parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"

[admin]
enabled = true
listen = "127.0.0.1:9090"
auth_token = "old-token"

[cache.l2]
enabled = false
dir_mode = "0700"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
dns_refresh_interval = "30s"

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
default_ttl = "10s"
)toml");
    ASSERT_OK(active);

    auto candidate = parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"

[admin]
enabled = false
listen = "127.0.0.1:9999"
auth_token = "new-token"

[cache]
stale_while_revalidate_enabled = false
stale_if_error_enabled = false
max_tags_per_object = 16
max_tag_length = 64

[cache.l2]
enabled = false
dir_mode = "0750"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
dns_refresh_interval = "5s"

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
default_ttl = "30s"
min_ttl = "5s"
max_ttl = "60s"
)toml");
    ASSERT_OK(candidate);

    auto plan_res = merge_for_hot_reload(*active, *candidate);
    ASSERT_OK(plan_res);
    const ReloadPlan& plan = *plan_res;

    // Restart-required fields flagged and preserved from active.
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "admin.enabled"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "admin.listen"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "cache.l2"));
    EXPECT_TRUE(plan.effective->admin.enabled);
    EXPECT_EQ(plan.effective->admin.listen.port, 9090u);
    EXPECT_EQ(plan.effective->cache.l2.dir_mode, 0700u);

    // Live-reloadable fields flagged and applied from candidate.
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "admin.auth_token"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "cache.policy"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "upstreams"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "routes"));
    EXPECT_EQ(plan.effective->admin.auth_token, "new-token");
    EXPECT_FALSE(plan.effective->cache.stale_while_revalidate_enabled);
    EXPECT_FALSE(plan.effective->cache.stale_if_error_enabled);
    EXPECT_EQ(plan.effective->cache.max_tags_per_object, 16u);
    EXPECT_EQ(plan.effective->cache.max_tag_length, 64u);
    EXPECT_EQ(plan.effective->upstreams[0].dns_refresh_interval.count(), 5'000);
    ASSERT_TRUE(plan.effective->routes[0].default_ttl.has_value());
    EXPECT_EQ(plan.effective->routes[0].default_ttl->count(), 30'000);
    ASSERT_TRUE(plan.effective->routes[0].min_ttl.has_value());
    EXPECT_EQ(plan.effective->routes[0].min_ttl->count(), 5'000);
    ASSERT_TRUE(plan.effective->routes[0].max_ttl.has_value());
    EXPECT_EQ(plan.effective->routes[0].max_ttl->count(), 60'000);
}

TEST(Config, TlsFieldsValidationAndHotReload) {
    // Defaults when TLS is omitted.
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_FALSE(def_cfg->server.tls.enabled);
    EXPECT_EQ(def_cfg->server.tls.min_version, "1.3");
    EXPECT_FALSE(def_cfg->server.tls.require_client_cert);
    EXPECT_TRUE(def_cfg->server.tls.http2);
    EXPECT_EQ(def_cfg->server.tls.max_concurrent_streams, 128u);
    EXPECT_FALSE(def_cfg->upstreams[0].tls);
    EXPECT_TRUE(def_cfg->upstreams[0].tls_verify);

    // Invalid max_concurrent_streams rejected (0 and > 1024).
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[server.tls]\nmax_concurrent_streams = 0\n"));
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[server.tls]\nmax_concurrent_streams = 1025\n"));

    // Valid http2 & max_concurrent_streams parsed even when TLS is disabled.
    auto h2_opts_only = parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[server.tls]\nhttp2 = false\nmax_concurrent_streams = 256\n");
    ASSERT_OK(h2_opts_only);
    EXPECT_FALSE(h2_opts_only->server.tls.http2);
    EXPECT_EQ(h2_opts_only->server.tls.max_concurrent_streams, 256u);

    // Invalid min_version rejected.
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[server.tls]\nmin_version = \"1.1\"\n"));

    // require_client_cert without client_ca_file rejected.
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[server.tls]\nrequire_client_cert = true\n"));

    // server.tls.enabled without cert_file / key_file rejected.
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[server.tls]\nenabled = true\ncert_file = \"/tmp/cert.pem\"\n"));

    // Upstream tls_client_cert without tls_client_key rejected (and vice versa).
    EXPECT_ERR(parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
tls_client_cert = "/tmp/client.pem"
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml"));
    EXPECT_ERR(parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
tls_client_key = "/tmp/client.key"
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml"));

    constexpr std::string_view kTlsFull = R"toml(
[server]
listen = "127.0.0.1:8443"

[server.tls]
enabled = true
cert_file = "/tmp/server.crt"
key_file = "/tmp/server.key"
min_version = "1.2"
client_ca_file = "/tmp/ca.crt"
require_client_cert = true
http2 = true
max_concurrent_streams = 256

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9443"]
tls = true
tls_sni = "origin.internal"
tls_ca_file = "/tmp/origin-ca.crt"
tls_verify = true
tls_client_cert = "/tmp/up-client.crt"
tls_client_key = "/tmp/up-client.key"

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml";

    auto parsed = parse_config_string(kTlsFull);
#ifndef HTTPCCACHE_ENABLE_TLS
    ASSERT_ERR(parsed);
    EXPECT_TRUE(parsed.error().message.find("HTTPCCACHE_ENABLE_TLS") != std::string::npos);

    auto up_tls_only = parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9443"]
tls = true
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml");
    ASSERT_ERR(up_tls_only);
    EXPECT_TRUE(up_tls_only.error().message.find("HTTPCCACHE_ENABLE_TLS") != std::string::npos);
#else
    ASSERT_OK(parsed);
    EXPECT_TRUE(parsed->server.tls.enabled);
    EXPECT_EQ(parsed->server.tls.cert_file, "/tmp/server.crt");
    EXPECT_EQ(parsed->server.tls.key_file, "/tmp/server.key");
    EXPECT_EQ(parsed->server.tls.min_version, "1.2");
    EXPECT_EQ(parsed->server.tls.client_ca_file, "/tmp/ca.crt");
    EXPECT_TRUE(parsed->server.tls.require_client_cert);
    EXPECT_TRUE(parsed->server.tls.http2);
    EXPECT_EQ(parsed->server.tls.max_concurrent_streams, 256u);
    EXPECT_TRUE(parsed->upstreams[0].tls);
    EXPECT_EQ(parsed->upstreams[0].tls_sni, "origin.internal");
    EXPECT_EQ(parsed->upstreams[0].tls_ca_file, "/tmp/origin-ca.crt");
    EXPECT_TRUE(parsed->upstreams[0].tls_verify);
    EXPECT_EQ(parsed->upstreams[0].tls_client_cert, "/tmp/up-client.crt");
    EXPECT_EQ(parsed->upstreams[0].tls_client_key, "/tmp/up-client.key");

    // Hot reload: server.tls.enabled is restart-required, cert/key/CA & upstream TLS live-reloadable.
    Config candidate = *parsed;
    candidate.server.tls.enabled = false;
    candidate.server.tls.cert_file = "/tmp/server-v2.crt";
    candidate.server.tls.key_file = "/tmp/server-v2.key";
    candidate.server.tls.http2 = false;
    candidate.server.tls.max_concurrent_streams = 64;
    candidate.upstreams[0].tls_sni = "origin-v2.internal";
    auto plan = merge_for_hot_reload(*parsed, candidate);
    ASSERT_OK(plan);
    EXPECT_TRUE(contains_str(plan->diff.restart_required, "server.tls.enabled"));
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "server.tls"));
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "upstreams"));
    EXPECT_TRUE(plan->effective->server.tls.enabled);
    EXPECT_EQ(plan->effective->server.tls.cert_file, "/tmp/server-v2.crt");
    EXPECT_FALSE(plan->effective->server.tls.http2);
    EXPECT_EQ(plan->effective->server.tls.max_concurrent_streams, 64u);
    EXPECT_EQ(plan->effective->upstreams[0].tls_sni, "origin-v2.internal");
#endif
}

TEST(Config, V210FieldsDefaultsValidationAndHotReload) {
    // 1. Verify v2.1.0 defaults on minimal config.
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_EQ(def_cfg->server.max_total_h2_streams, 4096u);
    EXPECT_EQ(def_cfg->server.max_connections_per_ip, 0u);
    EXPECT_FALSE(def_cfg->server.access_log);
    EXPECT_TRUE(def_cfg->server.disable_core_dumps);
    EXPECT_FALSE(def_cfg->server.tls.session_tickets);
    EXPECT_EQ(def_cfg->admin.auth_token_file, "");
    EXPECT_FALSE(def_cfg->admin.auth_token_loaded_from_file);
    EXPECT_FALSE(def_cfg->admin.require_metrics_auth);
    EXPECT_EQ(def_cfg->admin.purge_rate_limit_per_sec, 100u);
    EXPECT_FALSE(def_cfg->admin.tls_enabled);
    EXPECT_EQ(def_cfg->admin.tls_cert_file, "");
    EXPECT_EQ(def_cfg->admin.tls_key_file, "");
    EXPECT_EQ(def_cfg->admin.tls_client_ca_file, "");
    EXPECT_FALSE(def_cfg->routes[0].allow_ttl_synthesis_with_cookie);
    EXPECT_EQ(def_cfg->cache.l2.max_tag_index_bytes, 64ULL * 1024 * 1024);

    // 2. Explicit parsing of v2.1.0 fields.
    constexpr std::string_view kV210Toml = R"toml(
[server]
listen = "127.0.0.1:8080"
max_total_h2_streams = 2048
max_connections_per_ip = 128
access_log = true
disable_core_dumps = false

[server.tls]
session_tickets = true

[admin]
enabled = true
listen = "127.0.0.1:9090"
auth_token = "tok"
require_metrics_auth = true
purge_rate_limit_per_sec = 0
tls_enabled = false
tls_cert_file = "/tmp/admin.crt"
tls_key_file = "/tmp/admin.key"
tls_client_ca_file = "/tmp/admin-ca.crt"

[cache.l2]
enabled = false
max_tag_index_bytes = "16MiB"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
allow_ttl_synthesis_with_cookie = true
)toml";
    auto parsed = parse_config_string(kV210Toml);
    ASSERT_OK(parsed);
    EXPECT_EQ(parsed->server.max_total_h2_streams, 2048u);
    EXPECT_EQ(parsed->server.max_connections_per_ip, 128u);
    EXPECT_TRUE(parsed->server.access_log);
    EXPECT_FALSE(parsed->server.disable_core_dumps);
    EXPECT_TRUE(parsed->server.tls.session_tickets);
    EXPECT_EQ(parsed->admin.auth_token, "tok");
    EXPECT_TRUE(parsed->admin.require_metrics_auth);
    EXPECT_EQ(parsed->admin.purge_rate_limit_per_sec, 0u);
    EXPECT_FALSE(parsed->admin.tls_enabled);
    EXPECT_EQ(parsed->admin.tls_cert_file, "/tmp/admin.crt");
    EXPECT_EQ(parsed->admin.tls_key_file, "/tmp/admin.key");
    EXPECT_EQ(parsed->admin.tls_client_ca_file, "/tmp/admin-ca.crt");
    EXPECT_EQ(parsed->cache.l2.max_tag_index_bytes, 16ULL * 1024 * 1024);
    EXPECT_TRUE(parsed->routes[0].allow_ttl_synthesis_with_cookie);

    // 3. Semantic validation errors.
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[server]\nmax_total_h2_streams = 0\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[admin]\ntls_enabled = true\ntls_cert_file = \"/tmp/a.crt\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\nenabled = true\nmax_tag_index_bytes = 0\n"));
    {
        Config bad = *def_cfg;
        bad.admin.tls_cert_file = "/tmp/bad\npath";
        EXPECT_ERR(validate_config(bad));
    }
    auto adm_tls = parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[admin]\ntls_enabled = true\ntls_cert_file = \"/tmp/a.crt\"\n"
        "tls_key_file = \"/tmp/a.key\"\ntls_client_ca_file = \"/tmp/ca.crt\"\n");
#ifndef HTTPCCACHE_ENABLE_TLS
    ASSERT_ERR(adm_tls);
    EXPECT_TRUE(adm_tls.error().message.find("HTTPCCACHE_ENABLE_TLS") != std::string::npos);
#else
    ASSERT_OK(adm_tls);
    EXPECT_TRUE(adm_tls->admin.tls_enabled);
#endif

    // 4. Hot-reload classification (live vs startup-only).
    auto plan_res = merge_for_hot_reload(*def_cfg, *parsed);
    ASSERT_OK(plan_res);
    const ReloadPlan& plan = *plan_res;

    // Live-reloadable fields applied from candidate.
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "server.max_total_h2_streams"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "server.max_connections_per_ip"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "server.access_log"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "server.tls"));
    EXPECT_TRUE(contains_str(plan.diff.live_changes, "routes"));
    EXPECT_EQ(plan.effective->server.max_total_h2_streams, 2048u);
    EXPECT_EQ(plan.effective->server.max_connections_per_ip, 128u);
    EXPECT_TRUE(plan.effective->server.access_log);
    EXPECT_TRUE(plan.effective->server.tls.session_tickets);
    EXPECT_TRUE(plan.effective->routes[0].allow_ttl_synthesis_with_cookie);

    // Startup-only fields flagged restart_required and preserved from active.
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "server.disable_core_dumps"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "admin.require_metrics_auth"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "admin.purge_rate_limit_per_sec"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "admin.tls"));
    EXPECT_TRUE(contains_str(plan.diff.restart_required, "cache.l2"));
    EXPECT_TRUE(plan.effective->server.disable_core_dumps);
    EXPECT_FALSE(plan.effective->admin.require_metrics_auth);
    EXPECT_EQ(plan.effective->admin.purge_rate_limit_per_sec, 100u);
    EXPECT_EQ(plan.effective->admin.tls_cert_file, "");
    EXPECT_EQ(plan.effective->cache.l2.max_tag_index_bytes, 64ULL * 1024 * 1024);
}

TEST(Config, AdminAuthTokenFileSecurityChecksAndHotReload) {
    const std::filesystem::path tmp_dir =
        std::filesystem::temp_directory_path() /
        ("httpccache_tok_test_" + std::to_string(static_cast<unsigned long>(::getpid())));
    std::filesystem::remove_all(tmp_dir);
    ASSERT_TRUE(std::filesystem::create_directories(tmp_dir));

    auto write_tok_file = [&](const std::string& name, std::string_view content, mode_t mode) {
        const std::filesystem::path p = tmp_dir / name;
        {
            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        }
        EXPECT_EQ(::chmod(p.c_str(), mode), 0);
        return p.string();
    };

    // 1. Valid 0600 file with trailing CRLF trimmed.
    const std::string ok_600 = write_tok_file("tok_600", "super-secret-token\r\n", 0600);
    auto cfg_600 = parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[admin]\nenabled = true\nauth_token_file = \"" + ok_600 + "\"\n");
    ASSERT_OK(cfg_600);
    EXPECT_EQ(cfg_600->admin.auth_token, "super-secret-token");
    EXPECT_EQ(cfg_600->admin.auth_token_file, ok_600);
    EXPECT_TRUE(cfg_600->admin.auth_token_loaded_from_file);
    EXPECT_OK(validate_config(*cfg_600));

    // 2. Valid 0440 (group-read, no group-write, no world bits) allowed.
    const std::string ok_440 = write_tok_file("tok_440", "k8s-secret-tok\n", 0440);
    auto cfg_440 = parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[admin]\nenabled = true\nauth_token_file = \"" + ok_440 + "\"\n");
    ASSERT_OK(cfg_440);
    EXPECT_EQ(cfg_440->admin.auth_token, "k8s-secret-tok");

    // 3. Reject world-readable (0644), world-exec (0601), group-writable (0660), owner-exec (0700).
    const std::string bad_644 = write_tok_file("tok_644", "secret\n", 0644);
    EXPECT_ERR(load_admin_auth_token_file(bad_644));
    const std::string bad_601 = write_tok_file("tok_601", "secret\n", 0601);
    EXPECT_ERR(load_admin_auth_token_file(bad_601));
    const std::string bad_660 = write_tok_file("tok_660", "secret\n", 0660);
    EXPECT_ERR(load_admin_auth_token_file(bad_660));
    const std::string bad_700 = write_tok_file("tok_700", "secret\n", 0700);
    EXPECT_ERR(load_admin_auth_token_file(bad_700));

    // 4. Allow Kubernetes Secret-style symlink (..data/ -> regular 0440/0600 file),
    //    while rejecting directories and FIFOs without hanging (O_NONBLOCK + S_ISREG).
    const std::filesystem::path data_dir = tmp_dir / "..data";
    ASSERT_TRUE(std::filesystem::create_directories(data_dir));
    const std::filesystem::path k8s_target = data_dir / "auth_token";
    {
        std::ofstream ofs(k8s_target, std::ios::binary | std::ios::trunc);
        ofs << "k8s-mounted-secret\n";
    }
    EXPECT_EQ(::chmod(k8s_target.c_str(), 0440), 0);
    const std::filesystem::path sym_path = tmp_dir / "tok_symlink";
    std::filesystem::create_symlink(k8s_target, sym_path);
    auto sym_tok = load_admin_auth_token_file(sym_path.string());
    ASSERT_OK(sym_tok);
    EXPECT_EQ(*sym_tok, "k8s-mounted-secret");
    EXPECT_ERR(load_admin_auth_token_file(tmp_dir.string()));

    const std::filesystem::path fifo_path = tmp_dir / "tok_fifo";
    ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);
    EXPECT_ERR(load_admin_auth_token_file(fifo_path.string()));

    // Verify AdminConfig Rule-of-5 copy/move preserves token and zeroes moved-from token.
    {
        AdminConfig adm1;
        adm1.auth_token = "ephemeral-secret-token-value-123456";
        AdminConfig adm2(adm1);
        EXPECT_EQ(adm2.auth_token, "ephemeral-secret-token-value-123456");
        AdminConfig adm3(std::move(adm1));
        EXPECT_EQ(adm3.auth_token, "ephemeral-secret-token-value-123456");
        EXPECT_TRUE(adm1.auth_token.empty());
    }

    // 5. Reject empty / CRLF-only file and embedded control characters.
    const std::string bad_empty = write_tok_file("tok_empty", "\r\n", 0600);
    EXPECT_ERR(load_admin_auth_token_file(bad_empty));
    const std::string bad_ctl = write_tok_file("tok_ctl", "line1\nline2\n", 0600);
    EXPECT_ERR(load_admin_auth_token_file(bad_ctl));

    // 6. Reject both auth_token and auth_token_file set (TOML and programmatic).
    EXPECT_ERR(parse_config_string(
        std::string(kMinimalValidConfig) +
        "\n[admin]\nauth_token = \"inline\"\nauth_token_file = \"" + ok_600 + "\"\n"));
    {
        auto base = parse_config_string(kMinimalValidConfig);
        ASSERT_OK(base);
        Config both = *base;
        both.admin.auth_token = "inline";
        both.admin.auth_token_file = ok_600;
        both.admin.auth_token_loaded_from_file = false;
        EXPECT_ERR(validate_config(both));
    }

    // 7. Hot reload treats auth_token_file as startup-only.
    auto plan = merge_for_hot_reload(*cfg_600, *cfg_440);
    ASSERT_OK(plan);
    EXPECT_TRUE(contains_str(plan->diff.restart_required, "admin.auth_token_file"));
    EXPECT_FALSE(contains_str(plan->diff.live_changes, "admin.auth_token"));
    EXPECT_EQ(plan->effective->admin.auth_token_file, ok_600);
    EXPECT_EQ(plan->effective->admin.auth_token, "super-secret-token");

    std::filesystem::remove_all(tmp_dir);
}

TEST(Config, V220QueryKeyPolicyAndTlsAutoReloadValidationAndHotReload) {
    // 1. Defaults on minimal config.
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_EQ(def_cfg->server.tls.auto_reload_interval_ms, 0u);
    EXPECT_EQ(def_cfg->routes[0].query_key_mode, QueryKeyMode::Raw);
    EXPECT_TRUE(def_cfg->routes[0].query_strip_params.empty());
    EXPECT_TRUE(def_cfg->routes[0].query_allow_params.empty());
    EXPECT_FALSE(def_cfg->routes[0].query_sort_params);

    // 2. Valid parsing of all 4 query_key_mode values + lists + sort + auto_reload_interval_ms.
    constexpr std::string_view kV220Toml = R"toml(
[server]
listen = "127.0.0.1:8080"

[server.tls]
auto_reload_interval_ms = 60000

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]

[[routes]]
host = "a.example.com"
prefix = "/raw"
upstream = "app"
query_key_mode = "raw"
query_sort_params = true

[[routes]]
host = "a.example.com"
prefix = "/strip-all"
upstream = "app"
query_key_mode = "strip_all"

[[routes]]
host = "a.example.com"
prefix = "/strip-list"
upstream = "app"
query_key_mode = "strip_list"
query_strip_params = ["utm_source", "utm_medium", "fbclid"]
query_sort_params = true

[[routes]]
host = "a.example.com"
prefix = "/allow-list"
upstream = "app"
query_key_mode = "allow_list"
query_allow_params = ["id", "page"]
query_sort_params = false
)toml";
    auto parsed = parse_config_string(kV220Toml);
    ASSERT_OK(parsed);
    EXPECT_EQ(parsed->server.tls.auto_reload_interval_ms, 60'000u);
    ASSERT_EQ(parsed->routes.size(), 4u);
    EXPECT_EQ(parsed->routes[0].query_key_mode, QueryKeyMode::Raw);
    EXPECT_TRUE(parsed->routes[0].query_sort_params);
    EXPECT_EQ(parsed->routes[1].query_key_mode, QueryKeyMode::StripAll);
    EXPECT_EQ(parsed->routes[2].query_key_mode, QueryKeyMode::StripList);
    ASSERT_EQ(parsed->routes[2].query_strip_params.size(), 3u);
    EXPECT_EQ(parsed->routes[2].query_strip_params[0], "utm_source");
    EXPECT_TRUE(parsed->routes[2].query_sort_params);
    EXPECT_EQ(parsed->routes[3].query_key_mode, QueryKeyMode::AllowList);
    ASSERT_EQ(parsed->routes[3].query_allow_params.size(), 2u);
    EXPECT_EQ(parsed->routes[3].query_allow_params[1], "page");
    EXPECT_FALSE(parsed->routes[3].query_sort_params);

    // Boundary values for auto_reload_interval_ms (0, 1000, 86400000 valid; 1, 999, 86400001 invalid).
    EXPECT_OK(parse_config_string(std::string(kMinimalValidConfig) +
                                  "\n[server.tls]\nauto_reload_interval_ms = 0\n"));
    EXPECT_OK(parse_config_string(std::string(kMinimalValidConfig) +
                                  "\n[server.tls]\nauto_reload_interval_ms = 1000\n"));
    EXPECT_OK(parse_config_string(std::string(kMinimalValidConfig) +
                                  "\n[server.tls]\nauto_reload_interval_ms = 86400000\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[server.tls]\nauto_reload_interval_ms = 1\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[server.tls]\nauto_reload_interval_ms = 999\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[server.tls]\nauto_reload_interval_ms = 86400001\n"));

    // Invalid query_key_mode and invalid query_*_params entries.
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
query_key_mode = "unknown_mode"
)toml"));
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
query_key_mode = "strip_list"
query_strip_params = [""]
)toml"));
    for (std::string_view bad_param : {"a=b", "a&b", "a?b", "bad\nparam"}) {
        Config bad = *def_cfg;
        bad.routes[0].query_key_mode = QueryKeyMode::StripList;
        bad.routes[0].query_strip_params = {std::string(bad_param)};
        EXPECT_ERR(validate_config(bad));

        Config bad_allow = *def_cfg;
        bad_allow.routes[0].query_key_mode = QueryKeyMode::AllowList;
        bad_allow.routes[0].query_allow_params = {std::string(bad_param)};
        EXPECT_ERR(validate_config(bad_allow));
    }
    {
        Config too_many = *def_cfg;
        too_many.routes[0].query_key_mode = QueryKeyMode::StripList;
        for (int i = 0; i < 129; ++i) {
            too_many.routes[0].query_strip_params.push_back("p" + std::to_string(i));
        }
        EXPECT_ERR(validate_config(too_many));

        too_many.routes[0].query_strip_params.pop_back();
        EXPECT_OK(validate_config(too_many));
    }

    // 3. Hot reload: query key fields live-reload via "routes", auto_reload_interval_ms via "server.tls".
    auto plan = merge_for_hot_reload(*def_cfg, *parsed);
    ASSERT_OK(plan);
    EXPECT_FALSE(plan->diff.has_restart_required());
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "server.tls"));
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "routes"));
    EXPECT_EQ(plan->effective->server.tls.auto_reload_interval_ms, 60'000u);
    ASSERT_EQ(plan->effective->routes.size(), 4u);
    EXPECT_EQ(plan->effective->routes[2].query_key_mode, QueryKeyMode::StripList);
    EXPECT_TRUE(plan->effective->routes[2].query_sort_params);
}

TEST(Config, V230Phase1SchemaValidationHotReloadAndSecretFileParity) {
    // 1. Defaults preserve 100% backward compatibility.
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_FALSE(def_cfg->server.emit_request_id_header);
    EXPECT_EQ(def_cfg->admin.readiness_policy, ReadinessPolicy::RequiredClusters);
    EXPECT_EQ(def_cfg->cache.l2.sync_mode, L2SyncMode::Tombstones);
    ASSERT_EQ(def_cfg->upstreams.size(), 1u);
    EXPECT_TRUE(def_cfg->upstreams[0].required_for_readyz);
    EXPECT_FALSE(def_cfg->upstreams[0].retry_on_5xx);
    EXPECT_EQ(def_cfg->upstreams[0].max_retries, 1u);
    EXPECT_EQ(def_cfg->upstreams[0].retry_budget_percent, 20u);
    EXPECT_TRUE(def_cfg->upstreams[0].happy_eyeballs);
    ASSERT_EQ(def_cfg->routes.size(), 1u);
    EXPECT_EQ(def_cfg->routes[0].max_stream_duration_ms, 0ULL);

    // 2. Parse all new v2.3.0 TOML keys and enum values.
    constexpr std::string_view kV230Toml = R"toml(
[server]
listen = "127.0.0.1:8080"
emit_request_id_header = true

[admin]
enabled = true
readiness_policy = "any_cluster"

[cache.l2]
enabled = false
sync_mode = "batch"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
required_for_readyz = false
retry_on_5xx = true
max_retries = 3
retry_budget_percent = 50
happy_eyeballs = false

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
max_stream_duration_ms = 60000
)toml";
    auto parsed = parse_config_string(kV230Toml);
    ASSERT_OK(parsed);
    EXPECT_TRUE(parsed->server.emit_request_id_header);
    EXPECT_EQ(parsed->admin.readiness_policy, ReadinessPolicy::AnyCluster);
    EXPECT_EQ(parsed->cache.l2.sync_mode, L2SyncMode::Batch);
    EXPECT_FALSE(parsed->upstreams[0].required_for_readyz);
    EXPECT_TRUE(parsed->upstreams[0].retry_on_5xx);
    EXPECT_EQ(parsed->upstreams[0].max_retries, 3u);
    EXPECT_EQ(parsed->upstreams[0].retry_budget_percent, 50u);
    EXPECT_FALSE(parsed->upstreams[0].happy_eyeballs);
    EXPECT_EQ(parsed->routes[0].max_stream_duration_ms, 60'000ULL);

    // All readiness_policy variants and L2 sync_mode variants parse cleanly.
    for (auto [str_val, expected] : std::initializer_list<std::pair<std::string_view, ReadinessPolicy>>{
             {"drain_only", ReadinessPolicy::DrainOnly},
             {"any_cluster", ReadinessPolicy::AnyCluster},
             {"all_clusters", ReadinessPolicy::AllClusters},
             {"required_clusters", ReadinessPolicy::RequiredClusters},
         }) {
        auto c = parse_config_string(std::string(kMinimalValidConfig) +
                                     "\n[admin]\nreadiness_policy = \"" + std::string(str_val) +
                                     "\"\n");
        ASSERT_OK(c);
        EXPECT_EQ(c->admin.readiness_policy, expected);
    }
    for (auto [str_val, expected] : std::initializer_list<std::pair<std::string_view, L2SyncMode>>{
             {"none", L2SyncMode::None},
             {"tombstones", L2SyncMode::Tombstones},
             {"batch", L2SyncMode::Batch},
         }) {
        auto c = parse_config_string(std::string(kMinimalValidConfig) +
                                     "\n[cache.l2]\nsync_mode = \"" + std::string(str_val) + "\"\n");
        ASSERT_OK(c);
        EXPECT_EQ(c->cache.l2.sync_mode, expected);
    }

    // AdminConfig Rule-of-5 copy/move preserves readiness_policy.
    {
        AdminConfig a1;
        a1.readiness_policy = ReadinessPolicy::DrainOnly;
        AdminConfig a2(a1);
        EXPECT_EQ(a2.readiness_policy, ReadinessPolicy::DrainOnly);
        AdminConfig a3;
        a3 = a2;
        EXPECT_EQ(a3.readiness_policy, ReadinessPolicy::DrainOnly);
        AdminConfig a4(std::move(a2));
        EXPECT_EQ(a4.readiness_policy, ReadinessPolicy::DrainOnly);
        AdminConfig a5;
        a5 = std::move(a4);
        EXPECT_EQ(a5.readiness_policy, ReadinessPolicy::DrainOnly);
    }

    // 3. Reject invalid enum values and out-of-range numeric bounds.
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[admin]\nreadiness_policy = \"bogus\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[cache.l2]\nsync_mode = \"fsync_all\"\n"));
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
max_retries = 4
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml"));
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
retry_budget_percent = 101
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml"));
    EXPECT_ERR(parse_config_string(R"toml(
[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
[[routes]]
host = "*"
prefix = "/"
upstream = "app"
max_stream_duration_ms = -1
)toml"));
    {
        Config bad = *def_cfg;
        bad.routes[0].max_stream_duration_ms = std::numeric_limits<uint64_t>::max();
        EXPECT_ERR(validate_config(bad));
    }

    // 4. Hot-reload classification: emit_request_id_header, readiness_policy, upstreams, routes
    //    are live-reloadable; cache.l2.sync_mode is startup-only.
    auto plan = merge_for_hot_reload(*def_cfg, *parsed);
    ASSERT_OK(plan);
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "server.emit_request_id_header"));
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "admin.readiness_policy"));
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "upstreams"));
    EXPECT_TRUE(contains_str(plan->diff.live_changes, "routes"));
    EXPECT_TRUE(contains_str(plan->diff.restart_required, "cache.l2"));

    EXPECT_TRUE(plan->effective->server.emit_request_id_header);
    EXPECT_EQ(plan->effective->admin.readiness_policy, ReadinessPolicy::AnyCluster);
    EXPECT_FALSE(plan->effective->upstreams[0].required_for_readyz);
    EXPECT_TRUE(plan->effective->upstreams[0].retry_on_5xx);
    EXPECT_EQ(plan->effective->upstreams[0].max_retries, 3u);
    EXPECT_EQ(plan->effective->upstreams[0].retry_budget_percent, 50u);
    EXPECT_FALSE(plan->effective->upstreams[0].happy_eyeballs);
    EXPECT_EQ(plan->effective->routes[0].max_stream_duration_ms, 60'000ULL);
    // Startup-only sync_mode preserved from active!
    EXPECT_EQ(plan->effective->cache.l2.sync_mode, L2SyncMode::Tombstones);

    // 5. Shared secret-file stat validation parity (07137 mask + uid + regular file).
    struct stat st{};
    st.st_mode = S_IFREG | 0600;
    st.st_uid = ::geteuid();
    EXPECT_OK(util::validate_secret_file_stat(st, "test_secret"));
    st.st_mode = S_IFREG | 0400;
    EXPECT_OK(util::validate_secret_file_stat(st, "test_secret"));
    st.st_mode = S_IFREG | 0440;
    EXPECT_OK(util::validate_secret_file_stat(st, "test_secret"));
    st.st_mode = S_IFREG | 0640;
    EXPECT_OK(util::validate_secret_file_stat(st, "test_secret"));
    st.st_uid = 0; // root-owned K8s Secret mount
    EXPECT_OK(util::validate_secret_file_stat(st, "test_secret"));

    // Forbidden mode bits: group-exec (0650), owner-exec (0700), group-write (0660), world (0644),
    // setuid/setgid/sticky (04600/02600/01600).
    st.st_uid = ::geteuid();
    for (mode_t bad_mode : {mode_t{0650}, mode_t{0700}, mode_t{0660}, mode_t{0644}, mode_t{0601},
                            mode_t{04600}, mode_t{02600}, mode_t{01600}}) {
        st.st_mode = S_IFREG | bad_mode;
        EXPECT_ERR(util::validate_secret_file_stat(st, "test_secret"));
    }
    // Non-regular file rejected.
    st.st_mode = S_IFDIR | 0600;
    EXPECT_ERR(util::validate_secret_file_stat(st, "test_secret"));
    // Non-owner/non-root uid rejected.
    st.st_mode = S_IFREG | 0600;
    st.st_uid = ::geteuid() + 12345u;
    EXPECT_ERR(util::validate_secret_file_stat(st, "test_secret"));
}

TEST(Config, V240StrictEdgeFailClosedRules) {
    // Baseline valid strict_edge config (plain HTTP, loopback admin, allowed_hosts set,
    // max_connections_per_ip > 0).
    constexpr std::string_view kValidStrictEdge = R"toml(
[server]
listen = "127.0.0.1:8080"
strict_edge = true
max_connections_per_ip = 64
allowed_hosts = ["example.com"]

[admin]
enabled = true
listen = "127.0.0.1:9090"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml";
    auto base = parse_config_string(kValidStrictEdge);
    ASSERT_OK(base);
    EXPECT_TRUE(base->server.strict_edge);

    // Rule 1: empty server.allowed_hosts when any route has host = "*"
    {
        Config bad = *base;
        bad.server.allowed_hosts.clear();
        auto r = validate_config(bad);
        ASSERT_ERR(r);
        EXPECT_TRUE(r.error().message.find("allowed_hosts") != std::string::npos);

        // Passes if route does NOT have host = "*"
        bad.routes[0].host = "example.com";
        EXPECT_OK(validate_config(bad));
    }

    // Rule 2: server.max_connections_per_ip == 0
    {
        Config bad = *base;
        bad.server.max_connections_per_ip = 0;
        auto r = validate_config(bad);
        ASSERT_ERR(r);
        EXPECT_TRUE(r.error().message.find("max_connections_per_ip") != std::string::npos);
    }

    // Rule 3: any upstream with tls == true && tls_verify == false
    {
        Config bad = *base;
        bad.upstreams[0].tls = true;
        bad.upstreams[0].tls_verify = false;
        auto r = validate_config(bad);
        ASSERT_ERR(r);
        EXPECT_TRUE(r.error().message.find("strict_edge") != std::string::npos);
        EXPECT_TRUE(r.error().message.find("tls_verify") != std::string::npos);
    }

    // Rule 4: admin.enabled == true bound off-loopback without admin.tls_enabled AND auth/mTLS
    {
        // Off-loopback without TLS -> fail
        Config bad_no_tls = *base;
        bad_no_tls.admin.listen.host = "0.0.0.0";
        bad_no_tls.admin.auth_token = "secret-token";
        bad_no_tls.admin.tls_enabled = false;
        auto r1 = validate_config(bad_no_tls);
        ASSERT_ERR(r1);
        EXPECT_TRUE(r1.error().message.find("strict_edge") != std::string::npos);

        // Off-loopback with TLS enabled, but NO auth_token / auth_token_file / tls_client_ca_file -> fail
        Config bad_no_auth = *base;
        bad_no_auth.admin.listen.host = "10.0.0.5";
        bad_no_auth.admin.tls_enabled = true;
        bad_no_auth.admin.tls_cert_file = "/tmp/admin.crt";
        bad_no_auth.admin.tls_key_file = "/tmp/admin.key";
        auto r2 = validate_config(bad_no_auth);
        ASSERT_ERR(r2);
        EXPECT_TRUE(r2.error().message.find("strict_edge") != std::string::npos);

        // Loopback variants (::1, localhost, 127.0.1.1) pass without admin TLS
        for (std::string_view lb : {"::1", "localhost", "127.0.1.1"}) {
            Config ok_lb = *base;
            ok_lb.admin.listen.host = std::string(lb);
            EXPECT_OK(validate_config(ok_lb));
        }

        // Disabled off-loopback admin passes
        Config ok_disabled = *base;
        ok_disabled.admin.enabled = false;
        ok_disabled.admin.listen.host = "0.0.0.0";
        EXPECT_OK(validate_config(ok_disabled));
    }

    // Rule 5: server.tls.enabled == true && server.tls.auto_reload_interval_ms == 0
    {
        Config bad_tls = *base;
        bad_tls.server.tls.enabled = true;
        bad_tls.server.tls.cert_file = "/tmp/server.crt";
        bad_tls.server.tls.key_file = "/tmp/server.key";
        bad_tls.server.tls.auto_reload_interval_ms = 0;
        auto r = validate_config(bad_tls);
        ASSERT_ERR(r);
        EXPECT_TRUE(r.error().message.find("strict_edge") != std::string::npos);
        EXPECT_TRUE(r.error().message.find("auto_reload_interval_ms") != std::string::npos);
    }

    // strict_edge is startup-only (restart_required in reloader, preserved from active)
    {
        Config cand = *base;
        cand.server.strict_edge = false;
        auto plan = merge_for_hot_reload(*base, cand);
        ASSERT_OK(plan);
        EXPECT_TRUE(contains_str(plan->diff.restart_required, "server.strict_edge"));
        EXPECT_TRUE(plan->effective->server.strict_edge);
    }
}

TEST(Config, V240EdgePkiAndShieldSchemaValidationAndHotReload) {
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_FALSE(def_cfg->server.strict_edge);
    EXPECT_TRUE(def_cfg->server.tls.ocsp_staple_file.empty());
    EXPECT_TRUE(def_cfg->server.tls.crl_file.empty());
    EXPECT_TRUE(def_cfg->server.tls.certificates.empty());
    EXPECT_TRUE(def_cfg->upstreams[0].tls_crl_file.empty());
    EXPECT_TRUE(def_cfg->admin.tls_crl_file.empty());
    EXPECT_FALSE(def_cfg->shield.enabled);
    EXPECT_EQ(def_cfg->shield.mode, ShieldMode::Enforce);
    EXPECT_EQ(def_cfg->shield.ipv6_prefix_len, 64u);
    EXPECT_EQ(def_cfg->shield.rate_limit_table_size, 32768u);

    constexpr std::string_view kV240Toml = R"toml(
[server]
listen = "127.0.0.1:8080"

[server.tls]
enabled = false
client_ca_file = "/etc/httpccache/clients-ca.pem"
ocsp_staple_file = "/etc/httpccache/default.ocsp"
crl_file = "/etc/httpccache/clients.crl"

[[server.tls.certificates]]
domains = ["Example.COM", "*.api.example.com"]
cert_file = "/etc/httpccache/example.crt"
key_file = "/etc/httpccache/example.key"
ocsp_staple_file = "/etc/httpccache/example.ocsp"

[admin]
enabled = false
tls_client_ca_file = "/etc/httpccache/admin-ca.pem"
tls_crl_file = "/etc/httpccache/admin.crl"

[shield]
enabled = true
mode = "detect"
ipv6_prefix_len = 56
ip_allowlist = ["10.0.0.1/32", "2001:db8::/48"]
ip_denylist = ["10.0.0.0/8"]
max_tls_handshakes_per_sec = 20
tls_handshake_burst = 40
max_requests_per_sec = 100
request_burst = 200
max_4xx_per_sec = 10
error_4xx_burst = 20
rate_limit_table_size = 16384

[[shield.rules]]
name = "block-git"
mode = "enforce"
path_prefixes = ["/.git", "/.env"]
status = 403

[[shield.rules]]
name = "api-limits"
route_prefix = "/api/"
allow_methods = ["GET", "HEAD"]
header_name = "X-Api-Key"
header_missing = true
user_agent_contains = ["sqlmap"]
max_query_bytes = 1024
max_content_length = "1MiB"
status = 405

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
tls_crl_file = "/etc/httpccache/upstream.crl"

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml";

    auto parsed = parse_config_string(kV240Toml);
    ASSERT_OK(parsed);

    // Edge PKI parsed fields
    EXPECT_EQ(parsed->server.tls.ocsp_staple_file, "/etc/httpccache/default.ocsp");
    EXPECT_EQ(parsed->server.tls.crl_file, "/etc/httpccache/clients.crl");
    ASSERT_EQ(parsed->server.tls.certificates.size(), 1u);
    ASSERT_EQ(parsed->server.tls.certificates[0].domains.size(), 2u);
    EXPECT_EQ(parsed->server.tls.certificates[0].domains[0], "example.com");
    EXPECT_EQ(parsed->server.tls.certificates[0].domains[1], "*.api.example.com");
    EXPECT_EQ(parsed->server.tls.certificates[0].cert_file, "/etc/httpccache/example.crt");
    EXPECT_EQ(parsed->server.tls.certificates[0].key_file, "/etc/httpccache/example.key");
    EXPECT_EQ(parsed->server.tls.certificates[0].ocsp_staple_file, "/etc/httpccache/example.ocsp");
    EXPECT_EQ(parsed->admin.tls_crl_file, "/etc/httpccache/admin.crl");
    EXPECT_EQ(parsed->upstreams[0].tls_crl_file, "/etc/httpccache/upstream.crl");

    // AdminConfig Rule-of-5 copy/move preserves tls_crl_file
    {
        AdminConfig a1 = parsed->admin;
        EXPECT_EQ(a1.tls_crl_file, "/etc/httpccache/admin.crl");
        AdminConfig a2;
        a2 = a1;
        EXPECT_EQ(a2.tls_crl_file, "/etc/httpccache/admin.crl");
        AdminConfig a3(std::move(a1));
        EXPECT_EQ(a3.tls_crl_file, "/etc/httpccache/admin.crl");
        AdminConfig a4;
        a4 = std::move(a3);
        EXPECT_EQ(a4.tls_crl_file, "/etc/httpccache/admin.crl");
    }

    // Shield parsed fields
    EXPECT_TRUE(parsed->shield.enabled);
    EXPECT_EQ(parsed->shield.mode, ShieldMode::DetectOnly);
    EXPECT_EQ(parsed->shield.ipv6_prefix_len, 56u);
    EXPECT_EQ(parsed->shield.ip_allowlist.size(), 2u);
    EXPECT_EQ(parsed->shield.ip_denylist.size(), 1u);
    EXPECT_EQ(parsed->shield.max_tls_handshakes_per_sec, 20u);
    EXPECT_EQ(parsed->shield.tls_handshake_burst, 40u);
    EXPECT_EQ(parsed->shield.max_requests_per_sec, 100u);
    EXPECT_EQ(parsed->shield.request_burst, 200u);
    EXPECT_EQ(parsed->shield.max_4xx_per_sec, 10u);
    EXPECT_EQ(parsed->shield.error_4xx_burst, 20u);
    EXPECT_EQ(parsed->shield.rate_limit_table_size, 16384u);
    ASSERT_EQ(parsed->shield.rules.size(), 2u);
    EXPECT_EQ(parsed->shield.rules[0].name, "block-git");
    ASSERT_TRUE(parsed->shield.rules[0].mode.has_value());
    EXPECT_EQ(*parsed->shield.rules[0].mode, ShieldMode::Enforce);
    EXPECT_FALSE(parsed->shield.rules[1].mode.has_value());
    EXPECT_EQ(parsed->shield.rules[1].max_query_bytes, 1024u);
    EXPECT_EQ(parsed->shield.rules[1].max_content_length, 1024ULL * 1024ULL);
    EXPECT_EQ(parsed->shield.rules[1].status, 405u);

    // Hot-reload classification: server.tls, admin.tls_crl_file, upstreams, shield all live-reload
    {
        Config reload_base = *def_cfg;
        reload_base.admin.tls_client_ca_file = "/etc/httpccache/admin-ca.pem";
        auto plan = merge_for_hot_reload(reload_base, *parsed);
        ASSERT_OK(plan);
        EXPECT_FALSE(plan->diff.has_restart_required());
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "server.tls"));
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "admin.tls_crl_file"));
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "upstreams"));
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "shield"));
        EXPECT_EQ(plan->effective->server.tls.certificates.size(), 1u);
        EXPECT_EQ(plan->effective->admin.tls_crl_file, "/etc/httpccache/admin.crl");
        EXPECT_EQ(plan->effective->upstreams[0].tls_crl_file, "/etc/httpccache/upstream.crl");
        EXPECT_TRUE(plan->effective->shield.enabled);
        EXPECT_EQ(plan->effective->shield.rules.size(), 2u);
    }

    // SNI validation rejections
    {
        Config bad = *def_cfg;
        bad.server.tls.certificates.push_back(SniCertificateConfig{
            .domains = {}, .cert_file = "/a.crt", .key_file = "/a.key"});
        EXPECT_ERR(validate_config(bad));
    }
    for (std::string_view bad_dom : {"*", "*.", "*.*.example.com", "example.com:443", "bad host",
                                     "-bad.com", "bad..com"}) {
        Config bad = *def_cfg;
        bad.server.tls.certificates.push_back(SniCertificateConfig{
            .domains = {std::string(bad_dom)}, .cert_file = "/a.crt", .key_file = "/a.key"});
        EXPECT_ERR(validate_config(bad));
    }
    {
        Config bad = *def_cfg;
        bad.server.tls.certificates.push_back(SniCertificateConfig{
            .domains = {"ok.example.com"}, .cert_file = "", .key_file = "/a.key"});
        EXPECT_ERR(validate_config(bad));
    }
    {
        Config too_many_sni = *def_cfg;
        for (int i = 0; i < 129; ++i) {
            too_many_sni.server.tls.certificates.push_back(SniCertificateConfig{
                .domains = {"h" + std::to_string(i) + ".example.com"},
                .cert_file = "/a.crt",
                .key_file = "/a.key"});
        }
        EXPECT_ERR(validate_config(too_many_sni));
        too_many_sni.server.tls.certificates.pop_back();
        EXPECT_OK(validate_config(too_many_sni));
    }

    // Shield validation rejections
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nmode = \"bogus\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nipv6_prefix_len = 31\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nipv6_prefix_len = 129\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nrate_limit_table_size = 255\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nrate_limit_table_size = 262145\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nenabled = true\n[[shield.rules]]\nname = \"r\"\n"
                                   "path_prefixes = [\"/a\"]\nstatus = 500\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nenabled = true\n[[shield.rules]]\nname = \"empty\"\n"));
    EXPECT_ERR(parse_config_string(std::string(kMinimalValidConfig) +
                                   "\n[shield]\nenabled = true\n[[shield.rules]]\nname = \"badhdr\"\n"
                                   "header_missing = true\n"));
    {
        Config too_many_rules = *def_cfg;
        for (int i = 0; i < 129; ++i) {
            ShieldRuleConfig r;
            r.name = "rule-" + std::to_string(i);
            r.path_prefixes = {"/p" + std::to_string(i)};
            too_many_rules.shield.rules.push_back(std::move(r));
        }
        EXPECT_ERR(validate_config(too_many_rules));
        too_many_rules.shield.rules.pop_back();
        EXPECT_OK(validate_config(too_many_rules));
    }
}

TEST(Config, V300Phase3FieldsValidationAndHotReload) {
    // 1. Verify defaults on minimal config
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);
    EXPECT_TRUE(def_cfg->cache.serve_range_from_cache);
    EXPECT_FALSE(def_cfg->routes[0].allow_websocket);
    EXPECT_FALSE(def_cfg->upstreams[0].http2);

    // 2. Parse explicit serve_range_from_cache, allow_websocket, and http2=false
    auto explicit_cfg = parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"

[cache]
serve_range_from_cache = false

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
http2 = false

[[routes]]
host = "*"
prefix = "/ws"
upstream = "app"
allow_websocket = true
)toml");
    ASSERT_OK(explicit_cfg);
    EXPECT_FALSE(explicit_cfg->cache.serve_range_from_cache);
    EXPECT_FALSE(explicit_cfg->upstreams[0].http2);
    EXPECT_TRUE(explicit_cfg->routes[0].allow_websocket);

    // 3. Hot-reload classification: serve_range_from_cache -> cache.policy, allow_websocket -> routes
    {
        auto plan = merge_for_hot_reload(*def_cfg, *explicit_cfg);
        ASSERT_OK(plan);
        EXPECT_FALSE(plan->diff.has_restart_required());
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "cache.policy"));
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "routes"));
        EXPECT_FALSE(plan->effective->cache.serve_range_from_cache);
        EXPECT_TRUE(plan->effective->routes[0].allow_websocket);
    }

    // 4. upstream.http2 = true without tls = true MUST ALWAYS fail validation
    {
        auto bad_no_tls = parse_config_string(R"toml(
[server]
listen = "127.0.0.1:8080"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9000"]
tls = false
http2 = true

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml");
        ASSERT_ERR(bad_no_tls);
        EXPECT_NE(bad_no_tls.error().message.find("tls=true"), std::string::npos);
    }

    // 5. upstream.http2 = true with tls = true depends on compile-time HTTPCCACHE_ENABLE_H2
    {
        constexpr std::string_view kH2UpstreamToml = R"toml(
[server]
listen = "127.0.0.1:8080"

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9443"]
tls = true
http2 = true

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
)toml";
        auto res = parse_config_string(kH2UpstreamToml);
#ifdef HTTPCCACHE_ENABLE_H2
        ASSERT_OK(res);
        EXPECT_TRUE(res->upstreams[0].tls);
        EXPECT_TRUE(res->upstreams[0].http2);

        // Live-reloadable via "upstreams"
        auto plan = merge_for_hot_reload(*def_cfg, *res);
        ASSERT_OK(plan);
        EXPECT_FALSE(plan->diff.has_restart_required());
        EXPECT_TRUE(contains_str(plan->diff.live_changes, "upstreams"));
        EXPECT_TRUE(plan->effective->upstreams[0].http2);
#else
        ASSERT_ERR(res);
        EXPECT_TRUE(res.error().message.find("HTTPCCACHE_ENABLE_H2") != std::string::npos ||
                    res.error().message.find("HTTPCCACHE_ENABLE_TLS") != std::string::npos);
#endif
    }
}

TEST(Config, V301StrictEdgeMetricsAuthCrlWithoutCaDuplicateSniAndStreamDurationCap) {
    auto def_cfg = parse_config_string(kMinimalValidConfig);
    ASSERT_OK(def_cfg);

    // 1. #203 #8: strict_edge + off-loopback admin requires tls_client_ca_file OR require_metrics_auth=true
    {
        Config base = *def_cfg;
        base.server.strict_edge = true;
        base.server.max_connections_per_ip = 64;
        base.server.allowed_hosts = {"example.com"};
        base.admin.enabled = true;
        base.admin.listen = {.host = "0.0.0.0", .port = 9090};
        base.admin.tls_enabled = true;
        base.admin.tls_cert_file = "/tmp/admin.crt";
        base.admin.tls_key_file = "/tmp/admin.key";
        base.admin.auth_token = "strong-token";
        base.admin.require_metrics_auth = false;

        // Without mTLS CA and without require_metrics_auth -> rejected!
        auto r_unauth_metrics = validate_config(base);
        ASSERT_ERR(r_unauth_metrics);
        EXPECT_NE(r_unauth_metrics.error().message.find("require_metrics_auth"), std::string::npos);

        // With require_metrics_auth=true -> accepted when TLS compiled in (else TLS compile error)
        Config with_metrics_auth = base;
        with_metrics_auth.admin.require_metrics_auth = true;
#ifdef HTTPCCACHE_ENABLE_TLS
        EXPECT_OK(validate_config(with_metrics_auth));
#else
        auto r_no_tls = validate_config(with_metrics_auth);
        ASSERT_ERR(r_no_tls);
        EXPECT_NE(r_no_tls.error().message.find("HTTPCCACHE_ENABLE_TLS"), std::string::npos);
#endif

        // With mTLS client CA and require_metrics_auth=false -> accepted (mTLS protects /metrics)
        Config with_mtls = base;
        with_mtls.admin.tls_client_ca_file = "/tmp/admin-ca.pem";
#ifdef HTTPCCACHE_ENABLE_TLS
        EXPECT_OK(validate_config(with_mtls));
#else
        auto r_no_tls_mtls = validate_config(with_mtls);
        ASSERT_ERR(r_no_tls_mtls);
        EXPECT_NE(r_no_tls_mtls.error().message.find("HTTPCCACHE_ENABLE_TLS"), std::string::npos);
#endif
    }

    // 2. #203 #12: CRL without CA / tls_verify=false rejected in validate_config()
    {
        Config bad_srv_crl = *def_cfg;
        bad_srv_crl.server.tls.crl_file = "/etc/httpccache/clients.crl";
        auto r1 = validate_config(bad_srv_crl);
        ASSERT_ERR(r1);
        EXPECT_NE(r1.error().message.find("client_ca_file"), std::string::npos);

        Config bad_adm_crl = *def_cfg;
        bad_adm_crl.admin.tls_crl_file = "/etc/httpccache/admin.crl";
        auto r2 = validate_config(bad_adm_crl);
        ASSERT_ERR(r2);
        EXPECT_NE(r2.error().message.find("tls_client_ca_file"), std::string::npos);

        Config bad_up_crl = *def_cfg;
        bad_up_crl.upstreams[0].tls_verify = false;
        bad_up_crl.upstreams[0].tls_crl_file = "/etc/httpccache/upstream.crl";
        auto r3 = validate_config(bad_up_crl);
        ASSERT_ERR(r3);
        EXPECT_NE(r3.error().message.find("tls_verify"), std::string::npos);
    }

    // 3. #203 #12: Duplicate SNI domains across [[server.tls.certificates]] rejected
    {
        Config dup_exact = *def_cfg;
        dup_exact.server.tls.certificates.push_back(SniCertificateConfig{
            .domains = {"api.example.com"}, .cert_file = "/a.crt", .key_file = "/a.key"});
        dup_exact.server.tls.certificates.push_back(SniCertificateConfig{
            .domains = {"API.example.com"}, .cert_file = "/b.crt", .key_file = "/b.key"});
        auto r1 = validate_config(dup_exact);
        ASSERT_ERR(r1);
        EXPECT_NE(r1.error().message.find("duplicate SNI domain"), std::string::npos);

        Config dup_wild = *def_cfg;
        dup_wild.server.tls.certificates.push_back(SniCertificateConfig{
            .domains = {"*.cdn.example.com", "*.CDN.example.com"},
            .cert_file = "/a.crt",
            .key_file = "/a.key"});
        auto r2 = validate_config(dup_wild);
        ASSERT_ERR(r2);
        EXPECT_NE(r2.error().message.find("duplicate SNI domain"), std::string::npos);
    }

    // 4. #204 #6: route.max_stream_duration_ms capped at 31,536,000,000 ms (1 year)
    {
        Config ok_cap = *def_cfg;
        ok_cap.routes[0].max_stream_duration_ms = 31'536'000'000ULL;
        EXPECT_OK(validate_config(ok_cap));

        Config bad_cap = *def_cfg;
        bad_cap.routes[0].max_stream_duration_ms = 31'536'000'001ULL;
        auto r = validate_config(bad_cap);
        ASSERT_ERR(r);
        EXPECT_NE(r.error().message.find("max_stream_duration_ms"), std::string::npos);
    }
}
