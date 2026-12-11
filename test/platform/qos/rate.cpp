#include <ext/doctest/doctest.h>
#include <platform/qos/rate.hpp>

#include <string>
#include <vector>

#include <algorithm>
#include <array>
#include <limits>
#include <random>

using namespace qos;

TEST_CASE("platform/qos: rate changes clamp retained credit and settle the previous epoch")
{
    Bucket reduced;
    REQUIRE(reduced.replace(*Policy::OneSecond(800, 0), 1, 1000));
    REQUIRE(reduced.replace(*Policy::OneSecond(160, 0), 2, 1000));
    CHECK(Admit(21, 1000, &reduced) == Admission::FirstLimit);

    Bucket increased;
    REQUIRE(increased.replace(*Policy::OneSecond(800, 0), 1, 1000));
    REQUIRE(Admit(100, 1000, &increased) == Admission::Accepted);
    REQUIRE(increased.replace(*Policy::OneSecond(1600, 0), 2, 501000));
    CHECK(Admit(51, 501000, &increased) == Admission::FirstLimit);
    CHECK(Admit(50, 501000, &increased) == Admission::Accepted);
    CHECK_FALSE(increased.replace(*Policy::OneSecond(800, 0), 1, 501000));
    CHECK_FALSE(increased.replace(*Policy::OneSecond(800, 0), 2, 501000));
    REQUIRE(increased.replace(*Policy::OneSecond(1600, 0), 2, 501000));
    CHECK(Admit(1, 501000, &increased) == Admission::FirstLimit);
    REQUIRE(increased.replace(Policy::Unlimited(), 3, 501000));
    CHECK(Admit(300, 501000, &increased) == Admission::Accepted);
    REQUIRE(increased.replace(*Policy::OneSecond(1600, 0), 4, 601000));
    CHECK(Admit(1, 601000, &increased) == Admission::FirstLimit);
    CHECK(Admit(1, 606000, &increased) == Admission::Accepted);
    REQUIRE(increased.replace(Policy::Absent(), 5, 606000));
    CHECK(Admit(300, 606000, &increased) == Admission::Accepted);
}

TEST_CASE("platform/qos: numeric boundaries and one credit for a shared identity")
{
    Bucket low;
    REQUIRE(low.replace(*Policy::OneSecond(1, 1500), 1, 100));
    CHECK(Admit(1, 8000099, &low) == Admission::FirstLimit);
    CHECK(Admit(1, 8000100, &low, &low) == Admission::Accepted);
    CHECK(low.counters().admitted.packets == 1);
    CHECK(Admit(1, 100, &low) == Admission::FirstLimit);
    CHECK(Admit(1500, std::numeric_limits<Tick>::max(), &low) == Admission::Accepted);
    CHECK(Admit(1, std::numeric_limits<Tick>::max(), &low) == Admission::FirstLimit);

    Bucket high;
    REQUIRE(high.replace(*Policy::OneSecond(MaximumRate, 1500), 1, 10));
    CHECK(Admit(MaximumBurst, 10, &high) == Admission::Accepted);
    CHECK(Admit(1, 10, &high) == Admission::FirstLimit);
    CHECK(Admit(MaximumBurst, std::numeric_limits<Tick>::max(), &high) == Admission::Accepted);
    CHECK_FALSE(Policy::OneSecond(MaximumRate + 1, 1500));
    CHECK_FALSE(Policy::OneSecond(10, MaximumBurst + 1));
    CHECK_FALSE(Policy::Finite(10, 1, 2));
    REQUIRE(high.replace(*Policy::OneSecond(0, 1500), 2, std::numeric_limits<Tick>::max()));
    CHECK(Admit(1, std::numeric_limits<Tick>::max(), &high) == Admission::FirstLimit);
}

TEST_CASE("platform/qos: atomic hierarchy agrees with independent cumulative reference")
{
    struct Reference
    {
        int64_t rate{};
        int64_t burst{};
        int64_t millibits{};
        uint64_t admitted{};
        uint64_t rejected{};
    };
    std::array<Bucket, 3> buckets;
    std::array<Reference, 3> reference{{{19127, 1100, 5900000, 0, 0},
                                         {11213, 900, 4500000, 0, 0},
                                         {8777, 850, 4100000, 0, 0}}};
    std::array<uint64_t, 3> generations{1, 1, 1};
    Tick now = 0;
    for (size_t i = 0; i < buckets.size(); ++i)
    {
        auto &r = reference[i];
        r.millibits -= r.millibits % 8000;
        REQUIRE(buckets[i].replace(*Policy::Finite(r.rate, r.burst, r.millibits / 8000), 1, now));
    }

    std::mt19937 random(313844);
    for (unsigned step = 0; step < 4000; ++step)
    {
        const auto millis = random() % 90;
        now += millis * 1000;
        for (auto &r : reference)
            r.millibits = std::min(r.burst * 8000, r.millibits + static_cast<int64_t>(millis) * r.rate);
        const unsigned branch = 1 + random() % 2;
        if (step % 37 == 0)
        {
            const unsigned index = random() % 3;
            auto &r = reference[index];
            r.rate = 1100 + random() % 28000;
            r.burst = 300 + random() % 801;
            r.millibits = std::min(r.millibits, r.burst * 8000);
            REQUIRE(buckets[index].replace(*Policy::Finite(r.rate, r.burst, r.burst), ++generations[index], now));
            continue;
        }

        const auto bytes = 40 + random() % 450;
        const auto cost = static_cast<int64_t>(bytes) * 8000;
        Admission expected = Admission::Accepted;
        if (reference[0].millibits < cost)
        {
            reference[0].rejected += bytes;
            expected = Admission::FirstLimit;
        }
        else if (reference[branch].millibits < cost)
        {
            reference[branch].rejected += bytes;
            expected = Admission::SecondLimit;
        }
        else
        {
            for (const auto index : {0u, branch})
            {
                reference[index].millibits -= cost;
                reference[index].admitted += bytes;
            }
        }
        CAPTURE(step);
        CHECK(Admit(bytes, now, &buckets[0], &buckets[branch]) == expected);
    }
    for (size_t i = 0; i < buckets.size(); ++i)
    {
        CHECK(buckets[i].counters().admitted.bytes == reference[i].admitted);
        CHECK(buckets[i].counters().rejected.bytes == reference[i].rejected);
    }
}


namespace
{
std::vector<qos::Decision> g_decisions;
void CollectDecision(const qos::Decision &decision)
{
    g_decisions.push_back(decision);
}
} // namespace

TEST_CASE("platform/qos: optional decision sink reports refill, credit and admission")
{
    qos::SetDecisionSink(CollectDecision);
    g_decisions.clear();
    qos::Bucket bucket;
    const auto policy = qos::Policy::Finite(8000, 1000, 1000);
    REQUIRE(policy);
    REQUIRE(bucket.replace(*policy, 1, 0));
    CHECK(qos::Admit(400, 0, &bucket, nullptr, "ul") == qos::Admission::Accepted);
    CHECK(qos::Admit(700, 0, &bucket, nullptr, "ul") == qos::Admission::FirstLimit);
    qos::SetDecisionSink(nullptr);
    REQUIRE(g_decisions.size() == 2);
    const auto &first = g_decisions[0];
    CHECK(first.admitted);
    REQUIRE(first.tag != nullptr);
    CHECK(std::string(first.tag) == "ul");
    CHECK(first.bucket == 0);
    CHECK(first.creditBeforeRefill == 1000ull * 8'000'000);
    CHECK(first.creditAfterRefill == first.creditBeforeRefill);
    CHECK(first.creditAfter == first.creditAfterRefill - 400ull * 8'000'000);
    const auto &second = g_decisions[1];
    CHECK_FALSE(second.admitted);
    CHECK(second.admission == qos::Admission::FirstLimit);
    CHECK(second.bytes == 700);
}
