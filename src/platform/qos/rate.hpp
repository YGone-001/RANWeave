#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace qos
{

using Tick = uint64_t; // steady-clock microseconds
constexpr uint64_t MaximumRate = 4'000'000'000'000;
constexpr uint64_t MaximumBurst = MaximumRate / 8;
Tick Now();

class Policy
{
  public:
    enum class Kind { Absent, Unlimited, Finite };

    static Policy Absent() { return {}; }
    static Policy Unlimited() { return Policy{Kind::Unlimited, 0, 0, 0}; }
    static std::optional<Policy> Finite(uint64_t bitsPerSecond, uint64_t burstBytes, uint64_t initialBytes);
    static std::optional<Policy> OneSecond(uint64_t bitsPerSecond, uint64_t maxPacketBytes);

    Policy() = default;
    Kind kind() const { return m_kind; }
    uint64_t rate() const { return m_rate; }
    uint64_t burst() const { return m_burst; }
    uint64_t initial() const { return m_initial; }
    bool operator==(const Policy &other) const;
    bool operator!=(const Policy &other) const { return !(*this == other); }

  private:
    Kind m_kind{Kind::Absent};
    uint64_t m_rate{};
    uint64_t m_burst{};
    uint64_t m_initial{};

    Policy(Kind kind, uint64_t rate, uint64_t burst, uint64_t initial)
        : m_kind{kind}, m_rate{rate}, m_burst{burst}, m_initial{initial}
    {
    }
};

struct RatePair
{
    uint64_t uplink{};
    uint64_t downlink{};

    bool valid() const { return uplink <= MaximumRate && downlink <= MaximumRate; }
    bool operator==(const RatePair &other) const { return uplink == other.uplink && downlink == other.downlink; }
    bool operator!=(const RatePair &other) const { return !(*this == other); }
};

struct Traffic
{
    uint64_t packets{};
    uint64_t bytes{};

    void record(uint64_t size);
};

struct Counters
{
    Traffic offered;
    Traffic admitted;
    Traffic rejected;
    Traffic forwarded;
    Traffic forwardingFailed;
};

enum class Admission { Accepted, FirstLimit, SecondLimit };

// Bounded, opt-in per-decision diagnostic record. Disabled unless a sink is
// installed (for example from an application under a test environment flag).
struct Decision
{
    Tick now{};
    uint64_t bytes{};
    uint64_t creditBeforeRefill{};
    uint64_t creditAfterRefill{};
    uint64_t creditAfter{};
    uint64_t rate{};
    uint64_t burst{};
    int bucket{};
    const char *tag{};
    bool admitted{};
    Admission admission{Admission::Accepted};
};

using DecisionSink = void (*)(const Decision &);
void SetDecisionSink(DecisionSink sink);

class Bucket
{
  public:
    // One owner serializes updates, admission, and forwarding accounting.
    bool replace(Policy policy, uint64_t generation, Tick now);
    const Policy &policy() const { return m_policy; }
    uint64_t generation() const { return m_generation; }
    const Counters &counters() const { return m_counters; }
    void forwarding(uint64_t bytes, bool success);
    std::string summary() const;

  private:
    friend Admission Admit(uint64_t bytes, Tick now, Bucket *first, Bucket *second, const char *tag);

    Policy m_policy;
    Counters m_counters;
    uint64_t m_generation{};
    uint64_t m_credit{}; // bit-microseconds, including fractional bytes
    Tick m_last{};
    bool m_configuredFinite{};

    void refill(Tick now);
    bool allows(uint64_t bytes) const;
    void consume(uint64_t bytes);
};

// Resolve constraints in order. Report only the first refusal, and debit
// each distinct bucket exactly once, after both constraints pass.
Admission Admit(uint64_t bytes, Tick now, Bucket *first, Bucket *second = nullptr, const char *tag = nullptr);

struct Directions
{
    Bucket uplink;
    Bucket downlink;

    bool replace(std::optional<RatePair> rates, uint64_t generation, Tick now, uint64_t maxPacketBytes);
};

} // namespace qos
