// R1B: bounded, opt-in per-UE RLC/Uu forensics.
//
// The trace is off unless RANWEAVE_RLC_TRACE_DIR is set and the UE is named
// by RANWEAVE_RLC_TRACE_UES. Every event is kept in a bounded ring and, when
// enabled, written as one JSON line. The ring is flushed on an RLC failure so
// the events immediately before the failure survive whatever happens next.
#pragma once

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace lte::rlc::forensics
{

struct Record
{
    const char *role{"ue"};
    uint32_t ueId{0};
    uint64_t generation{0};
    uint8_t bearerId{0};
    // 0 = uplink, 1 = downlink. The bearer fills this from its role, so a UE
    // TX event is UL and an eNB TX event is DL.
    uint8_t direction{0};
    const char *event{""};
    const char *reason{""};
    uint16_t sn{0};
    uint16_t ackSn{0};
    uint16_t soStart{0};
    uint16_t soEnd{0};
    uint16_t nackCount{0};
    uint16_t vtA{0};
    uint16_t vtS{0};
    uint16_t vrR{0};
    uint16_t vrH{0};
    uint16_t outstanding{0};
    uint64_t transmissions{0};
    uint64_t retransmissions{0};
    uint64_t statusSent{0};
    uint64_t statusReceived{0};
    uint64_t statusRejected{0};
    uint64_t statusNacks{0};
    uint64_t related{0};
    uint8_t flags{0};
    std::string detail{};
};

namespace detail
{

struct Config
{
    bool enabled{false};
    std::string dir{};
    bool allUes{false};
    std::set<uint32_t> ueIds{};
    bool allEbis{true};
    std::set<uint8_t> ebiIds{};
    bool anomalyOnly{false};
    bool append{false};
    uint64_t maxEvents{50000};
    size_t ringSize{2048};
};

inline Config &config()
{
    static Config value;
    return value;
}

inline std::once_flag &once()
{
    static std::once_flag value;
    return value;
}

inline uint64_t &eventSequence()
{
    static uint64_t value = 0;
    return value;
}

inline uint64_t &eventsWritten()
{
    static uint64_t value = 0;
    return value;
}

inline std::mutex &mutex()
{
    static std::mutex value;
    return value;
}

inline bool parseIdList(const char *text, std::set<uint32_t> &out, bool &all)
{
    all = false;
    if (text == nullptr || *text == '\0')
        return false;
    if (std::string(text) == "all")
    {
        all = true;
        return true;
    }
    std::string value(text);
    size_t start = 0;
    while (start <= value.size())
    {
        const size_t comma = value.find(',', start);
        const std::string token = value.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        if (!token.empty())
        {
            char *end = nullptr;
            const unsigned long parsed = std::strtoul(token.c_str(), &end, 10);
            if (end != nullptr && *end == '\0' && parsed <= 0xFFFFFFFFUL)
                out.insert(static_cast<uint32_t>(parsed));
        }
        if (comma == std::string::npos)
            break;
        start = comma + 1;
    }
    return !out.empty();
}

inline void load()
{
    const char *directory = std::getenv("RANWEAVE_RLC_TRACE_DIR");
    if (directory == nullptr || *directory == '\0')
        return;
    Config &cfg = config();
    cfg.dir = directory;
    if (!parseIdList(std::getenv("RANWEAVE_RLC_TRACE_UES"), cfg.ueIds, cfg.allUes))
        return;
    const char *ebis = std::getenv("RANWEAVE_RLC_TRACE_EBIS");
    if (ebis != nullptr && *ebis != '\0' && std::string(ebis) != "all")
    {
        std::set<uint32_t> parsed;
        bool all = false;
        if (parseIdList(ebis, parsed, all) && !all)
        {
            cfg.allEbis = false;
            for (uint32_t value : parsed)
            {
                if (value <= 0xFFU)
                    cfg.ebiIds.insert(static_cast<uint8_t>(value));
            }
        }
    }
    const char *mode = std::getenv("RANWEAVE_RLC_TRACE_MODE");
    cfg.anomalyOnly = mode != nullptr && std::string(mode) == "anomaly";
    const char *append = std::getenv("RANWEAVE_RLC_TRACE_APPEND");
    cfg.append = append != nullptr && std::string(append) == "1";
    const char *maxEvents = std::getenv("RANWEAVE_RLC_TRACE_MAX");
    if (maxEvents != nullptr && *maxEvents != '\0')
    {
        char *end = nullptr;
        const unsigned long long parsed = std::strtoull(maxEvents, &end, 10);
        if (end != nullptr && *end == '\0' && parsed > 0)
            cfg.maxEvents = parsed;
    }
    const char *ring = std::getenv("RANWEAVE_RLC_TRACE_RING");
    if (ring != nullptr && *ring != '\0')
    {
        char *end = nullptr;
        const unsigned long parsed = std::strtoul(ring, &end, 10);
        if (end != nullptr && *end == '\0' && parsed >= 64)
            cfg.ringSize = parsed;
    }
    if (::mkdir(cfg.dir.c_str(), 0755) != 0 && errno != EEXIST)
        return;
    cfg.enabled = true;
}

inline std::string escape(const std::string &input)
{
    std::string out;
    out.reserve(input.size());
    for (char c : input)
    {
        if (c == '"' || c == '\\')
            out.push_back('\\');
        if (static_cast<unsigned char>(c) < 0x20)
            out.push_back(' ');
        else
            out.push_back(c);
    }
    return out;
}

struct Stream
{
    std::ofstream file{};
    std::deque<std::string> ring{};
    uint64_t written{0};
    bool truncated{false};
    bool openFailed{false};
};

inline std::string filePath(const Record &record)
{
    std::ostringstream name;
    name << config().dir << "/" << record.role << "-ue" << record.ueId << "-ebi"
         << static_cast<unsigned>(record.bearerId) << ".jsonl";
    return name.str();
}

inline Stream &streamFor(const Record &record)
{
    static std::map<std::string, Stream> streams;
    const std::string path = filePath(record);
    auto inserted = streams.try_emplace(path);
    if (!inserted.second)
        return inserted.first->second;
    Stream &stream = inserted.first->second;
    const auto mode = std::ios::out | std::ios::binary | (config().append ? std::ios::app : std::ios::trunc);
    stream.file.open(path, mode);
    if (!stream.file.is_open())
        stream.openFailed = true;
    return stream;
}

inline std::string lineFor(const Record &record, uint64_t sequence)
{
    std::ostringstream out;
    out << "{\"ts_ns\":" << std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                 .count()
        << ",\"seq\":" << sequence << ",\"role\":\"" << record.role << "\""
        << ",\"ue_id\":" << record.ueId << ",\"context_generation\":" << record.generation
        << ",\"bearer_id\":" << static_cast<unsigned>(record.bearerId)
        << ",\"rlc_entity_id\":" << ((record.ueId & 0xFFFFU) << 8U | record.bearerId)
        << ",\"direction\":\"" << (record.direction == 0 ? "ul" : "dl") << "\""
        << ",\"event_type\":\"" << record.event << "\""
        << ",\"reason\":\"" << escape(record.reason) << "\""
        << ",\"sn_or_ack_sn\":" << (record.event == std::string("rx_status") ||
                                            record.event == std::string("status_sent") ||
                                            record.event == std::string("rx_status_bad")
                                        ? record.ackSn
                                        : record.sn)
        << ",\"sn\":" << record.sn << ",\"ack_sn\":" << record.ackSn
        << ",\"so_start\":" << record.soStart << ",\"so_end\":" << record.soEnd
        << ",\"nack_count\":" << record.nackCount << ",\"vt_a\":" << record.vtA
        << ",\"vt_s\":" << record.vtS << ",\"vr_r\":" << record.vrR << ",\"vr_h\":" << record.vrH
        << ",\"outstanding\":" << record.outstanding << ",\"transmissions\":" << record.transmissions
        << ",\"retransmissions\":" << record.retransmissions
        << ",\"status_sent\":" << record.statusSent << ",\"status_received\":" << record.statusReceived
        << ",\"status_rejected\":" << record.statusRejected << ",\"status_nacks\":" << record.statusNacks
        << ",\"poll\":" << ((record.flags & 1U) != 0 ? 1 : 0)
        << ",\"related_sequence_id\":" << record.related;
    if (!record.detail.empty())
        out << ",\"detail\":\"" << escape(record.detail) << "\"";
    out << "}\n";
    return out.str();
}

inline void writeRing(Stream &stream, const Record &record, const char *why)
{
    // The ring is a failure-context copy, never a second copy of the main
    // stream: writing it into the same file would double every event the
    // analyzer counts.
    if (!stream.file.is_open())
        return;
    std::ofstream failure(filePath(record) + ".failure.jsonl",
                          std::ios::out | std::ios::binary | std::ios::trunc);
    if (!failure.is_open())
        return;
    std::ostringstream marker;
    marker << "{\"ts_ns\":" << std::chrono::duration_cast<std::chrono::nanoseconds>(
                                       std::chrono::steady_clock::now().time_since_epoch())
                                   .count()
           << ",\"role\":\"" << record.role << "\",\"ue_id\":" << record.ueId
           << ",\"bearer_id\":" << static_cast<unsigned>(record.bearerId)
           << ",\"event_type\":\"trace_ring_flush\",\"reason\":\"" << why << "\"}\n";
    failure << marker.str();
    for (const auto &line : stream.ring)
        failure << line;
    failure.flush();
}

} // namespace detail

inline bool Enabled()
{
    std::call_once(detail::once(), detail::load);
    return detail::config().enabled;
}

inline bool Targeted(const char *role, uint32_t ueId, uint8_t bearerId)
{
    if (!Enabled() || role == nullptr)
        return false;
    const auto &cfg = detail::config();
    if (!cfg.allUes && cfg.ueIds.count(ueId) == 0)
        return false;
    if (!cfg.allEbis && cfg.ebiIds.count(bearerId) == 0)
        return false;
    return true;
}

inline void Emit(const Record &record)
{
    if (!Enabled())
        return;
    const auto &cfg = detail::config();
    if (!cfg.allUes && cfg.ueIds.count(record.ueId) == 0)
        return;
    if (!cfg.allEbis && cfg.ebiIds.count(record.bearerId) == 0)
        return;
    std::lock_guard<std::mutex> lock(detail::mutex());
    detail::Stream &stream = detail::streamFor(record);
    if (stream.openFailed)
        return;
    const uint64_t sequence = ++detail::eventSequence();
    const std::string line = detail::lineFor(record, sequence);
    stream.ring.push_back(line);
    while (stream.ring.size() > cfg.ringSize)
        stream.ring.pop_front();

    const bool anomaly = std::string(record.event).find("fail") != std::string::npos ||
                         std::string(record.event).find("oow") != std::string::npos ||
                         std::string(record.event).find("bad") != std::string::npos ||
                         std::string(record.event).find("retx") != std::string::npos ||
                         std::string(record.event).find("status") != std::string::npos ||
                         std::string(record.event).find("expiry") != std::string::npos;
    if ((!cfg.anomalyOnly || anomaly) && stream.written < cfg.maxEvents)
    {
        stream.file << line;
        ++stream.written;
        if ((stream.written % 256) == 0)
            stream.file.flush();
        if (stream.written == cfg.maxEvents && !stream.truncated)
        {
            stream.truncated = true;
            stream.file << "{\"event_type\":\"trace_truncated\",\"role\":\"" << record.role
                        << "\",\"ue_id\":" << record.ueId << ",\"bearer_id\":"
                        << static_cast<unsigned>(record.bearerId) << "}\n";
            stream.file.flush();
        }
    }
    ++detail::eventsWritten();
    if (std::string(record.event) == "rlc_failed")
        detail::writeRing(stream, record, "rlc_failed");
}

inline void FlushFailure(const char *role, uint32_t ueId, uint8_t bearerId, const char *why)
{
    if (!Targeted(role, ueId, bearerId))
        return;
    Record record;
    record.role = role;
    record.ueId = ueId;
    record.bearerId = bearerId;
    record.event = "trace_ring_flush";
    std::lock_guard<std::mutex> lock(detail::mutex());
    detail::Stream &stream = detail::streamFor(record);
    detail::writeRing(stream, record, why == nullptr ? "manual" : why);
}

inline uint64_t EventsWritten()
{
    return detail::eventsWritten();
}

} // namespace lte::rlc::forensics
