#include "rate.hpp"

#include <algorithm>
#include <chrono>
#include <limits>

namespace qos
{
namespace
{
constexpr uint64_t ByteCost = 8'000'000;
static_assert(MaximumBurst <= std::numeric_limits<uint64_t>::max() / ByteCost);

DecisionSink g_decisionSink = nullptr;

void SaturatingAdd(uint64_t &counter, uint64_t amount)
{
    counter += std::min(amount, std::numeric_limits<uint64_t>::max() - counter);
}
} // namespace

void SetDecisionSink(DecisionSink sink)
{
    g_decisionSink = sink;
}

Tick Now()
{
    using namespace std::chrono;
    return static_cast<Tick>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

std::optional<Policy> Policy::Finite(uint64_t rate, uint64_t burst, uint64_t initial)
{
    if (rate > MaximumRate || burst > MaximumBurst || initial > burst || (rate == 0 && (burst || initial)) ||
        (rate != 0 && burst == 0))
        return std::nullopt;
    return Policy{Kind::Finite, rate, burst, initial};
}

std::optional<Policy> Policy::OneSecond(uint64_t rate, uint64_t maxPacketBytes)
{
    if (rate > MaximumRate || maxPacketBytes > MaximumBurst)
        return std::nullopt;
    if (rate == 0)
        return Finite(0, 0, 0);
    return Finite(rate, std::max((rate + 7) / 8, maxPacketBytes), rate / 8);
}

bool Policy::operator==(const Policy &other) const
{
    return m_kind == other.m_kind && m_rate == other.m_rate && m_burst == other.m_burst &&
           m_initial == other.m_initial;
}

void Traffic::record(uint64_t size)
{
    SaturatingAdd(packets, 1);
    SaturatingAdd(bytes, size);
}

void Bucket::refill(Tick now)
{
    if (now <= m_last)
        return;
    const auto elapsed = now - m_last;
    m_last = now;
    if (m_policy.kind() != Policy::Kind::Finite || m_policy.rate() == 0)
        return;

    const auto capacity = m_policy.burst() * ByteCost;
    const auto room = capacity - m_credit;
    const auto rate = m_policy.rate();
    m_credit += elapsed > room / rate ? room : elapsed * rate;
}

bool Bucket::replace(Policy policy, uint64_t generation, Tick now)
{
    if (generation == 0 || generation < m_generation || (generation == m_generation && policy != m_policy))
        return false;
    if (generation == m_generation)
        return true;

    refill(now);
    if (policy.kind() == Policy::Kind::Finite)
    {
        if (!m_configuredFinite)
            m_credit = policy.initial() * ByteCost;
        m_credit = std::min(m_credit, policy.burst() * ByteCost);
        m_configuredFinite = true;
    }
    else
        m_credit = 0;

    m_generation = generation;
    m_policy = policy;
    return true;
}

bool Bucket::allows(uint64_t bytes) const
{
    return m_policy.kind() != Policy::Kind::Finite || bytes <= m_credit / ByteCost;
}

void Bucket::consume(uint64_t bytes)
{
    if (m_policy.kind() == Policy::Kind::Finite)
        m_credit -= bytes * ByteCost;
    m_counters.admitted.record(bytes);
}

void Bucket::forwarding(uint64_t bytes, bool success)
{
    (success ? m_counters.forwarded : m_counters.forwardingFailed).record(bytes);
}

std::string Bucket::summary() const
{
    const auto traffic = [](const Traffic &c) {
        return std::to_string(c.packets) + "/" + std::to_string(c.bytes);
    };
    const char *kind = m_policy.kind() == Policy::Kind::Finite ? "finite" :
                       m_policy.kind() == Policy::Kind::Unlimited ? "unlimited" : "absent";
    return " policy=" + std::string(kind) + " rate=" + std::to_string(m_policy.rate()) +
           " burst=" + std::to_string(m_policy.burst()) + " generation=" + std::to_string(m_generation) +
           " offered=" + traffic(m_counters.offered) + " admitted=" + traffic(m_counters.admitted) +
           " rate-rejected=" + traffic(m_counters.rejected) + " forwarded=" + traffic(m_counters.forwarded) +
           " forwarding-failed=" + traffic(m_counters.forwardingFailed);
}

Admission Admit(uint64_t bytes, Tick now, Bucket *first, Bucket *second, const char *tag)
{
    if (first == second)
        second = nullptr;
    uint64_t before1 = 0, afterRefill1 = 0, before2 = 0, afterRefill2 = 0;
    if (first)
    {
        before1 = first->m_credit;
        first->refill(now);
        afterRefill1 = first->m_credit;
        first->m_counters.offered.record(bytes);
    }
    if (second)
    {
        before2 = second->m_credit;
        second->refill(now);
        afterRefill2 = second->m_credit;
        second->m_counters.offered.record(bytes);
    }
    const auto emit = [&](Bucket *bucket, int index, uint64_t before, uint64_t afterRefill, bool admitted,
                          Admission admission, uint64_t after) {
        if (g_decisionSink)
            g_decisionSink(Decision{now, bytes, before, afterRefill, after, bucket->policy().rate(),
                                    bucket->policy().burst(), index, tag, admitted, admission});
    };
    if (first && !first->allows(bytes))
    {
        first->m_counters.rejected.record(bytes);
        emit(first, 0, before1, afterRefill1, false, Admission::FirstLimit, afterRefill1);
        return Admission::FirstLimit;
    }
    if (second && !second->allows(bytes))
    {
        second->m_counters.rejected.record(bytes);
        emit(second, 1, before2, afterRefill2, false, Admission::SecondLimit, afterRefill2);
        return Admission::SecondLimit;
    }
    if (first)
    {
        first->consume(bytes);
        emit(first, 0, before1, afterRefill1, true, Admission::Accepted, first->m_credit);
    }
    if (second)
    {
        second->consume(bytes);
        emit(second, 1, before2, afterRefill2, true, Admission::Accepted, second->m_credit);
    }
    return Admission::Accepted;
}

bool Directions::replace(std::optional<RatePair> rates, uint64_t generation, Tick now, uint64_t maxPacketBytes)
{
    auto ul = rates ? Policy::OneSecond(rates->uplink, maxPacketBytes) : std::optional{Policy::Absent()};
    auto dl = rates ? Policy::OneSecond(rates->downlink, maxPacketBytes) : std::optional{Policy::Absent()};
    if (!ul || !dl || generation == 0 || generation < uplink.generation() || generation < downlink.generation() ||
        (generation == uplink.generation() && *ul != uplink.policy()) ||
        (generation == downlink.generation() && *dl != downlink.policy()))
        return false;
    uplink.replace(*ul, generation, now);
    downlink.replace(*dl, generation, now);
    return true;
}

} // namespace qos
