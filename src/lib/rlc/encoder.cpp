#include "encoder.hpp"

#include "func.hpp"

#include <memory>

namespace rlc
{
namespace
{

int read16(const uint8_t *data)
{
    return (data[0] << 8) | data[1];
}

void write16(uint8_t *data, int value)
{
    data[0] = value >> 8;
    data[1] = value & 0xff;
}

bool validData(const uint8_t *data, int size, ESegmentInfo si, int so)
{
    return data && size > 0 && so >= 0 && so < MaxSduSize && size <= MaxSduSize - so &&
           (si::requiresSo(si) ? so != 0 : so == 0);
}

template <typename T>
std::unique_ptr<T> decodeData(const uint8_t *data, int size, int header, ESegmentInfo si, int sn)
{
    if (size <= header)
        return nullptr;

    const int so = si::requiresSo(si) ? read16(data + header - 2) : 0;
    const int length = size - header;
    if (!validData(data + header, length, si, so))
        return nullptr;

    auto pdu = std::make_unique<T>();
    pdu->si = si;
    pdu->so = so;
    pdu->sn = sn;
    pdu->size = length;
    pdu->data = new uint8_t[length];
    std::memcpy(pdu->data, data + header, length);
    return pdu;
}

bool canEncodeData(const uint8_t *buffer, int capacity, const uint8_t *data, int size, int header, ESegmentInfo si,
                   int so)
{
    const int segment = static_cast<int>(si);
    return buffer && capacity >= header && size <= capacity - header && segment >= 0 && segment <= 3 &&
           validData(data, size, si, so);
}

} // namespace

UmdPdu *RlcEncoder::DecodeUmd(const uint8_t *data, int size, bool shortSn)
{
    if (!data || size <= 1)
        return nullptr;
    const auto si = static_cast<ESegmentInfo>(data[0] >> 6);
    const int header = func::UmdPduHeaderSize(shortSn ? 6 : 12, si);
    if (size <= header)
        return nullptr;
    int sn = 0;
    if (si != ESegmentInfo::FULL)
        sn = shortSn ? data[0] & 0x3f : ((data[0] & 0xf) << 8) | data[1];
    return decodeData<UmdPdu>(data, size, header, si, sn).release();
}

int RlcEncoder::EncodeUmd(uint8_t *buffer, int capacity, bool shortSn, ESegmentInfo si, int so, int sn,
                          const uint8_t *data, int size)
{
    const int width = shortSn ? 6 : 12;
    const int header = func::UmdPduHeaderSize(width, si);
    if (!canEncodeData(buffer, capacity, data, size, header, si, so) ||
        (si != ESegmentInfo::FULL && (sn < 0 || sn >= (1 << width))))
        return 0;

    buffer[0] = static_cast<int>(si) << 6;
    if (si != ESegmentInfo::FULL)
    {
        buffer[0] |= shortSn ? sn : sn >> 8;
        if (!shortSn)
            buffer[1] = sn & 0xff;
    }
    if (si::requiresSo(si))
        write16(buffer + header - 2, so);
    std::memcpy(buffer + header, data, size);
    return header + size;
}

AmdPdu *RlcEncoder::DecodeAmd(const uint8_t *data, int size, bool shortSn)
{
    if (!data || size <= 0 || (data[0] & 0x80) == 0)
        return nullptr;
    const auto si = static_cast<ESegmentInfo>((data[0] >> 4) & 3);
    const int header = func::AmdPduHeaderSize(shortSn ? 12 : 18, si);
    if (size <= header)
        return nullptr;
    const int sn = shortSn ? ((data[0] & 0xf) << 8) | data[1] : ((data[0] & 3) << 16) | read16(data + 1);
    auto pdu = decodeData<AmdPdu>(data, size, header, si, sn);
    if (pdu)
        pdu->p = (data[0] & 0x40) != 0;
    return pdu.release();
}

int RlcEncoder::EncodeAmd(uint8_t *buffer, int capacity, bool shortSn, ESegmentInfo si, int so, int sn,
                          const uint8_t *data, int size, bool poll)
{
    const int width = shortSn ? 12 : 18;
    const int header = func::AmdPduHeaderSize(width, si);
    if (!canEncodeData(buffer, capacity, data, size, header, si, so) || sn < 0 || sn >= (1 << width))
        return 0;
    buffer[0] = 0x80 | (poll ? 0x40 : 0) | (static_cast<int>(si) << 4) | (sn >> (shortSn ? 8 : 16));
    if (shortSn)
        buffer[1] = sn & 0xff;
    else
        write16(buffer + 1, sn);
    if (si::requiresSo(si))
        write16(buffer + header - 2, so);
    std::memcpy(buffer + header, data, size);
    return header + size;
}

StatusPdu *RlcEncoder::DecodeStatus(const uint8_t *data, int size, bool shortSn)
{
    if (!data || size < StatusHeaderSize || size > MaxStatusSize || (data[0] & 0xf0) != 0)
        return nullptr;
    auto status = std::make_unique<StatusPdu>();
    status->ackSn = shortSn ? ((data[0] & 0xf) << 8) | data[1]
                            : ((data[0] & 0xf) << 14) | (data[1] << 6) | (data[2] >> 2);
    bool more = (data[2] & (shortSn ? 0x80 : 2)) != 0;
    int cursor = StatusHeaderSize;
    const int fixedSize = shortSn ? 2 : 3;
    while (more)
    {
        if (size - cursor < fixedSize)
            return nullptr;
        const int nackSn = shortSn ? (data[cursor] << 4) | (data[cursor + 1] >> 4)
                                   : (read16(data + cursor) << 2) | (data[cursor + 2] >> 6);
        const int flags = data[cursor + fixedSize - 1] >> (shortSn ? 1 : 3);
        more = (flags & 4) != 0;
        const bool offsets = (flags & 2) != 0;
        const bool range = (flags & 1) != 0;
        cursor += fixedSize;
        if (size - cursor < (offsets ? 4 : 0) + (range ? 1 : 0))
            return nullptr;
        NackBlock block{nackSn, -1, -1, -1};
        if (offsets)
        {
            block.soStart = read16(data + cursor);
            block.soEnd = read16(data + cursor + 2);
            cursor += 4;
        }
        if (range)
            block.nackRange = data[cursor++];
        if (block.encodedSize(shortSn) == 0)
            return nullptr;
        status->nackBlocks.push_back(block);
    }
    return cursor == size ? status.release() : nullptr;
}

int RlcEncoder::EncodeStatus(uint8_t *buffer, int capacity, const StatusPdu &status, bool shortSn)
{
    const int size = status.calculatedSize(shortSn);
    if (!buffer || size == 0 || size > capacity)
        return 0;
    const int e1 = status.nackBlocks.empty() ? 0 : 1;
    if (shortSn)
    {
        write16(buffer, status.ackSn);
        buffer[2] = e1 << 7;
    }
    else
    {
        write16(buffer, status.ackSn >> 6);
        buffer[2] = ((status.ackSn & 0x3f) << 2) | (e1 << 1);
    }
    int cursor = StatusHeaderSize;
    for (size_t i = 0; i < status.nackBlocks.size(); ++i)
    {
        const auto &block = status.nackBlocks[i];
        const bool offsets = block.soStart >= 0;
        const bool range = block.nackRange >= 0;
        const int flags = ((i + 1 < status.nackBlocks.size()) << 2) | (offsets << 1) | range;
        if (shortSn)
        {
            write16(buffer + cursor, (block.nackSn << 4) | (flags << 1));
            cursor += 2;
        }
        else
        {
            write16(buffer + cursor, block.nackSn >> 2);
            buffer[cursor + 2] = ((block.nackSn & 3) << 6) | (flags << 3);
            cursor += 3;
        }
        if (offsets)
        {
            write16(buffer + cursor, block.soStart);
            write16(buffer + cursor + 2, block.soEnd);
            cursor += 4;
        }
        if (range)
            buffer[cursor++] = block.nackRange;
    }
    return size;
}

} // namespace rlc
