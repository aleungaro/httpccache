#include "test_framework.hpp"

#include "cache/coalesce.hpp"
#include "util/clock.hpp"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace httpccache;
using namespace httpccache::cache;

TEST(Singleflight, CollapseEarlyFanOutOrphanAndLeaderPromotion) {
    std::mutex mu;
    std::vector<std::pair<uint16_t, CoalesceNotification>> events;

    CoalesceTable tbl(1024, [&](uint16_t reactor_id, CoalesceNotification n) {
        std::scoped_lock lk(mu);
        events.emplace_back(reactor_id, std::move(n));
    });

    // 1. 1 leader + 4 waiters collapse and receive CachedHit
    const auto j0 = tbl.join_or_lead("k1", 0, 100);
    ASSERT_EQ(j0.role, JoinResult::Role::Leader);
    for (uint64_t i = 1; i <= 4; ++i) {
        const auto jw = tbl.join_or_lead("k1", static_cast<uint16_t>(i), 100 + i);
        EXPECT_EQ(jw.role, JoinResult::Role::Waiter);
        EXPECT_EQ(jw.flight_id, j0.flight_id);
    }
    auto resp = std::make_shared<StoredResponse>();
    EXPECT_EQ(tbl.finish_cached("k1", j0.flight_id, resp), 4u);
    EXPECT_EQ(tbl.active_flight_count(), 0u);
    ASSERT_EQ(events.size(), 4u);
    for (const auto& [rid, ev] : events) {
        EXPECT_EQ(ev.outcome, CoalesceOutcome::CachedHit);
        EXPECT_EQ(ev.response.get(), resp.get());
        (void)rid;
    }

    // 2. Early uncacheable fan-out (finish_pass) + cancel_waiter
    events.clear();
    const auto p0 = tbl.join_or_lead("k2", 0, 200);
    const auto pw1 = tbl.join_or_lead("k2", 1, 201);
    const auto pw2 = tbl.join_or_lead("k2", 2, 202);
    EXPECT_EQ(pw2.role, JoinResult::Role::Waiter);
    tbl.cancel_waiter("k2", pw1.flight_id, pw1.waiter_id);
    EXPECT_EQ(tbl.finish_pass("k2", p0.flight_id), 1u);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].second.conn_id, 202ULL);
    EXPECT_EQ(events[0].second.outcome, CoalesceOutcome::BypassToUpstream);

    // 3. Leader disconnect detaches as orphan if waiters remain; abort promotes waiter[0]
    events.clear();
    const auto a0 = tbl.join_or_lead("k3", 0, 300);
    const auto aw1 = tbl.join_or_lead("k3", 1, 301);
    const auto aw2 = tbl.join_or_lead("k3", 2, 302);
    (void)aw1;
    (void)aw2;
    EXPECT_TRUE(tbl.detach_leader("k3", a0.flight_id));
    tbl.leader_abort("k3", a0.flight_id);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].first, 1u);
    EXPECT_EQ(events[0].second.conn_id, 301ULL);
    EXPECT_EQ(events[0].second.outcome, CoalesceOutcome::PromotedToLeader);

    // Promoted leader now completes -> wakes remaining waiter 302!
    events.clear();
    EXPECT_EQ(tbl.finish_error("k3", a0.flight_id), 1u);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].second.conn_id, 302ULL);
    EXPECT_EQ(events[0].second.outcome, CoalesceOutcome::UpstreamError);
    EXPECT_EQ(tbl.active_flight_count(), 0u);
}

TEST(Singleflight, TwelveThreadStressNoDeadlocksOrRaces) {
    std::atomic<uint64_t> wakes{0};
    CoalesceTable tbl(1024, [&](uint16_t, CoalesceNotification) {
        wakes.fetch_add(1, std::memory_order_relaxed);
    });

    std::atomic<uint64_t> leaders{0};
    std::atomic<uint64_t> waiters{0};

    {
        std::vector<std::jthread> threads;
        for (uint16_t tid = 0; tid < 12; ++tid) {
            threads.emplace_back([&, tid]() {
                for (uint64_t i = 0; i < 500; ++i) {
                    const std::string key = "hot-" + std::to_string(i % 8);
                    const auto j = tbl.join_or_lead(key, tid, i);
                    if (j.role == JoinResult::Role::Leader) {
                        leaders.fetch_add(1, std::memory_order_relaxed);
                        if (i % 5 == 0) {
                            (void)tbl.finish_pass(key, j.flight_id);
                        } else {
                            (void)tbl.finish_cached(key, j.flight_id,
                                                    std::make_shared<StoredResponse>());
                        }
                    } else if (j.role == JoinResult::Role::Waiter) {
                        waiters.fetch_add(1, std::memory_order_relaxed);
                        if (i % 7 == 0) {
                            tbl.cancel_waiter(key, j.flight_id, j.waiter_id);
                        }
                    }
                }
            });
        }
    }

    EXPECT_EQ(tbl.active_flight_count(), 0u);
    EXPECT_GT(leaders.load(), 0ULL);
    EXPECT_GT(waiters.load() + wakes.load(), 0ULL);
}

TEST(Singleflight, PromotedWaiterConcurrentCancelReAbortsCleanly) {
    std::vector<CoalesceNotification> notifs;
    CoalesceTable tbl(16, [&](uint16_t, CoalesceNotification n) {
        notifs.push_back(std::move(n));
    });

    const auto leader = tbl.join_or_lead("k-promo", 0, 1);
    const auto w1 = tbl.join_or_lead("k-promo", 1, 2);
    const auto w2 = tbl.join_or_lead("k-promo", 2, 3);
    EXPECT_EQ(leader.role, JoinResult::Role::Leader);
    EXPECT_EQ(w1.role, JoinResult::Role::Waiter);
    EXPECT_EQ(w2.role, JoinResult::Role::Waiter);

    // Leader aborts -> w1 promoted (notification carries flight_key)
    tbl.leader_abort("k-promo", leader.flight_id);
    EXPECT_EQ(notifs.size(), 1u);
    EXPECT_EQ(notifs[0].conn_id, 2u);
    EXPECT_EQ(notifs[0].outcome, CoalesceOutcome::PromotedToLeader);
    EXPECT_EQ(notifs[0].flight_key, "k-promo");

    // SEC-04: w1 cancels concurrently before receiving PromotedToLeader -> must promote w2!
    tbl.cancel_waiter("k-promo", w1.flight_id, w1.waiter_id);
    EXPECT_EQ(notifs.size(), 2u);
    EXPECT_EQ(notifs[1].conn_id, 3u);
    EXPECT_EQ(notifs[1].outcome, CoalesceOutcome::PromotedToLeader);

    // w2 also cancels -> flight must be erased cleanly (no permanent 504 blackhole!)
    tbl.cancel_waiter("k-promo", w2.flight_id, w2.waiter_id);
    EXPECT_EQ(tbl.active_flight_count(), 0u);
}
