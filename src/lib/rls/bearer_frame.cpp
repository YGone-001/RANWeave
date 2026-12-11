#include "bearer_frame.hpp"

#include <utils/octet_view.hpp>

namespace rls
{
namespace
{

bool ValidDirection(BearerDirection direction)
{
    return direction == BearerDirection::Uplink || direction == BearerDirection::Downlink;
}

bool ValidBearer(SignallingBearer bearer)
{
    return bearer == SignallingBearer::Srb0 || bearer == SignallingBearer::Srb1;
}

bool ValidDataBinding(unsigned drb, unsigned channel, uint32_t generation)
{
    return drb >= 1 && drb <= 32 && channel >= 4 && channel <= 32 && generation != 0;
}

} // namespace

OctetString EncodeBearerFrame(const BearerFrame &frame)
{
    if (!ValidDirection(frame.direction) || !ValidBearer(frame.bearer) ||
        !frame.epoch || frame.pdu.length() < 1 || frame.pdu.length() > BearerGrantLimit)
        return {};

    const bool data = frame.data();
    if (data ? !ValidDataBinding(frame.drb, frame.lcid, frame.generation) : (frame.lcid || frame.generation))
        return {};

    const auto bearer = static_cast<uint8_t>(frame.bearer);
    OctetString wire;
    wire.appendOctet(data ? FullBearerProfileVersion : BearerProfileVersion);
    wire.appendOctet(static_cast<uint8_t>(frame.direction));
    wire.appendOctet(data ? frame.drb : bearer);
    wire.appendOctet(data ? frame.lcid : bearer);
    wire.appendOctet8(frame.epoch);
    if (data)
        wire.appendOctet4(frame.generation);
    wire.appendOctet2(frame.pdu.length());
    wire.append(frame.pdu);
    return wire;
}

std::optional<BearerFrame> DecodeBearerFrame(const OctetString &wire)
{
    if (wire.length() <= BearerHeaderSize || wire.length() > DataBearerHeaderSize + BearerGrantLimit)
        return std::nullopt;
    OctetView input(wire);
    const auto version = input.readI();
    const bool data = version == FullBearerProfileVersion;
    if (version != BearerProfileVersion && !data)
        return std::nullopt;
    const auto headerSize = data ? DataBearerHeaderSize : BearerHeaderSize;
    if (wire.length() <= headerSize || wire.length() > headerSize + BearerGrantLimit)
        return std::nullopt;
    const auto direction = static_cast<BearerDirection>(input.readI());
    const auto bearerId = input.readI();
    const auto bearer = static_cast<SignallingBearer>(bearerId);
    const auto channel = input.readI();
    const auto epoch = input.read8UL();
    const auto generation = data ? input.read4UI() : 0;
    const auto length = input.read2I();
    if (!ValidDirection(direction) || !epoch || static_cast<size_t>(length) != input.remainingSize() ||
        (data ? !ValidDataBinding(bearerId, channel, generation) : (!ValidBearer(bearer) || channel != bearerId)))
        return std::nullopt;
    BearerFrame result{direction, data ? SignallingBearer::Srb1 : bearer, epoch, input.readOctetString(length)};
    if (data)
    {
        result.drb = static_cast<uint8_t>(bearerId);
        result.lcid = static_cast<uint8_t>(channel);
        result.generation = generation;
    }
    return result;
}

} // namespace rls
