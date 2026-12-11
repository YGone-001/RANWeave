#pragma once

#include <deque>
#include <memory>
#include <sstream>
#include <stdexcept>

#include <lib/rlc/encoder.hpp>
#include <lib/rlc/rlc.hpp>

namespace nrRlcTest
{
using namespace rlc;
using Bytes = std::vector<uint8_t>;

struct Endpoint : IRlcConsumer
{
    std::vector<Bytes> delivered;
    std::vector<int> acknowledged;
    int failureCount{};
    std::unique_ptr<IRlcEntity> entity;

    void deliverSdu(IRlcEntity *owner, uint8_t *data, int size) override
    {
        if (owner != entity.get())
            throw std::logic_error("wrong bearer delivery callback owner");
        delivered.emplace_back(data, data + size);
    }

    void maxRetransmissionReached(IRlcEntity *owner) override
    {
        if (owner != entity.get())
            throw std::logic_error("wrong bearer failure callback owner");
        ++failureCount;
    }

    void sduSuccessfulDelivery(IRlcEntity *owner, int id) override
    {
        if (owner != entity.get())
            throw std::logic_error("wrong bearer acknowledgement callback owner");
        acknowledged.push_back(id);
    }

    bool submit(const Bytes &bytes, int id)
    {
        return entity->tryReceiveSdu(bytes.data(), static_cast<int>(bytes.size()), id);
    }

    RlcDataVolume volume()
    {
        RlcDataVolume result;
        entity->calculateDataVolume(result);
        return result;
    }
};

struct AmProfile
{
    int width;
    int capacity{1024};
    int pollPdu{-1};
    int pollByte{-1};
    int maxRetry{3};
    int pollTime{20};
    int reassemblyTime{10};
    int statusTime{};
};

class Bearer
{
    struct Frame
    {
        int from;
        int64_t due;
        Bytes bytes;
    };

    int64_t now{};
    std::deque<Frame> inFlight;
    std::deque<std::string> history;

    void event(const char *kind, int side, int count)
    {
        if (history.size() == 32)
            history.pop_front();
        std::ostringstream line;
        line << now << "ms " << kind << " side=" << side << " bytes=" << count;
        history.push_back(line.str());
    }

    void drain()
    {
        for (auto it = inFlight.begin(); it != inFlight.end();)
        {
            if (it->due > now)
            {
                ++it;
                continue;
            }
            event("receive", 1 - it->from, it->bytes.size());
            endpoints[1 - it->from].entity->receivePdu(it->bytes.data(), it->bytes.size());
            it = inFlight.erase(it);
        }
    }

  public:
    Endpoint endpoints[2];

    enum class Mode { TM, UM };

    Bearer(Mode mode, int width = 6, int tx = 1024, int rx = 1024, int reassembly = 10)
    {
        for (auto &side : endpoints)
            side.entity.reset(mode == Mode::TM ? NewTmEntity(&side, tx) : NewUmEntity(&side, width, reassembly, tx, rx));
    }

    explicit Bearer(AmProfile p)
    {
        for (auto &side : endpoints)
            side.entity.reset(NewAmEntity(&side, p.width, p.capacity, p.capacity, p.pollPdu, p.pollByte,
                                          p.maxRetry, p.pollTime, p.reassemblyTime, p.statusTime));
    }

    std::string trace() const
    {
        std::ostringstream result;
        for (const auto &line : history)
            result << line << '\n';
        return result.str();
    }

    Bytes grant(int from, int capacity)
    {
        event("grant", from, capacity);
        Bytes wire(capacity);
        const int size = endpoints[from].entity->createPdu(wire.data(), capacity);
        if (size < 0 || size > capacity)
            throw std::logic_error("RLC exceeded grant\n" + trace());
        wire.resize(size);
        return wire;
    }

    // Zero copies means loss. Delay is attached to each individual direction/frame.
    void route(int from, const Bytes &bytes, int64_t delay = 0, int copies = 1)
    {
        if (bytes.empty())
            return;
        if (copies == 0)
            event("drop", from, bytes.size());
        for (int copy = 0; copy < copies; ++copy)
            inFlight.push_back({from, now + delay, bytes});
        drain();
    }

    Bytes send(int from, int capacity, int64_t delay = 0, int copies = 1)
    {
        auto wire = grant(from, capacity);
        route(from, wire, delay, copies);
        return wire;
    }

    void advance(int64_t time)
    {
        if (time < now)
            throw std::logic_error("attempted to rewind test time");
        now = time;
        for (auto &side : endpoints)
            side.entity->timerCycle(now);
        drain();
    }

    void reestablish()
    {
        inFlight.clear();
        for (auto &side : endpoints)
            side.entity->reestablishment();
        event("new-generation", 0, 0);
    }
};

inline std::unique_ptr<AmdPdu> amd(const Bytes &wire, bool shortSn)
{
    return std::unique_ptr<AmdPdu>(RlcEncoder::DecodeAmd(wire.data(), wire.size(), shortSn));
}

inline std::unique_ptr<StatusPdu> status(const Bytes &wire, bool shortSn)
{
    return std::unique_ptr<StatusPdu>(RlcEncoder::DecodeStatus(wire.data(), wire.size(), shortSn));
}

inline Bytes feedback(const StatusPdu &pdu, bool shortSn)
{
    Bytes bytes(pdu.calculatedSize(shortSn));
    if (RlcEncoder::EncodeStatus(bytes.data(), bytes.size(), pdu, shortSn) == 0)
        throw std::logic_error("invalid test STATUS");
    return bytes;
}

} // namespace nrRlcTest
