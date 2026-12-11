#include "func.hpp"

#include <algorithm>

namespace rlc::func
{

RxInsert RxBuffer::insert(const RxPdu &pdu, int capacity)
{
    auto entry = entries.find(pdu.sn);
    if (entry != entries.end() && entry->second.delivered)
        return RxInsert::Duplicate;

    const int end = pdu.so + pdu.size;
    const bool last = si::hasLast(pdu.si);
    std::vector<ByteRange> unseen;
    int cursor = pdu.so;
    if (entry != entries.end())
    {
        const auto &assembly = entry->second;
        if (assembly.end >= 0 && (end > assembly.end || (last && end != assembly.end)))
            return RxInsert::Rejected;
        for (const auto &[start, bytes] : assembly.chunks)
        {
            const int chunkEnd = start + static_cast<int>(bytes.size());
            if (last && chunkEnd > end)
                return RxInsert::Rejected;
            if (cursor < end && start > cursor)
                unseen.push_back({cursor, std::min(start, end)});
            cursor = std::max(cursor, std::min(chunkEnd, end));
        }
    }
    if (cursor < end)
        unseen.push_back({cursor, end});
    if (unseen.empty() && (!last || (entry != entries.end() && entry->second.end >= 0)))
        return RxInsert::Duplicate;

    int additional = 0;
    for (const auto &range : unseen)
        additional += range.end - range.begin;
    if (additional > capacity - used)
        return RxInsert::Rejected;

    std::map<int, std::vector<uint8_t>> additions;
    for (const auto &range : unseen)
        additions.emplace(range.begin, std::vector<uint8_t>(pdu.data + range.begin - pdu.so,
                                                             pdu.data + range.end - pdu.so));
    auto &assembly = entries.try_emplace(pdu.sn).first->second;
    assembly.chunks.merge(additions);
    assembly.bytes += additional;
    used += additional;
    if (last)
        assembly.end = end;
    return RxInsert::Stored;
}

std::vector<uint8_t> RxBuffer::takeIfComplete(int sn)
{
    auto entry = entries.find(sn);
    if (entry == entries.end())
        return {};
    auto &assembly = entry->second;
    if (assembly.delivered || assembly.end < 0 || assembly.bytes != assembly.end)
        return {};

    std::vector<uint8_t> data;
    data.reserve(assembly.end);
    for (const auto &[offset, bytes] : assembly.chunks)
        data.insert(data.end(), bytes.begin(), bytes.end());
    used -= assembly.bytes;
    assembly.bytes = 0;
    assembly.chunks.clear();
    assembly.delivered = true;
    return data;
}

bool RxBuffer::delivered(int sn) const
{
    auto entry = entries.find(sn);
    return entry != entries.end() && entry->second.delivered;
}

bool RxBuffer::hasGap(int sn) const
{
    auto entry = entries.find(sn);
    if (entry == entries.end())
        return false;

    int end = 0;
    for (const auto &[start, bytes] : entry->second.chunks)
    {
        if (start != end)
            return true;
        end = start + static_cast<int>(bytes.size());
    }
    return false;
}

std::vector<ByteRange> RxBuffer::missing(int sn) const
{
    auto entry = entries.find(sn);
    if (entry == entries.end())
        return {{0, MaxSduSize}};
    if (entry->second.delivered)
        return {};

    std::vector<ByteRange> gaps;
    int end = 0;
    for (const auto &[start, bytes] : entry->second.chunks)
    {
        if (end < start)
            gaps.push_back({end, start});
        end = start + static_cast<int>(bytes.size());
    }
    const int sduEnd = entry->second.end < 0 ? MaxSduSize : entry->second.end;
    if (end < sduEnd)
        gaps.push_back({end, sduEnd});
    return gaps;
}

} // namespace rlc::func
