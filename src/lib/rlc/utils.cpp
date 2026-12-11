#include "utils.hpp"

namespace rlc
{

int NackBlock::encodedSize(bool shortSn) const
{
    if (nackSn < 0 || nackSn >= (1 << (shortSn ? 12 : 18)) ||
        (nackRange != -1 && (nackRange < 1 || nackRange > 255)))
        return 0;

    const int fixedSize = shortSn ? 2 : 3;
    if (soStart == -1 && soEnd == -1)
        return fixedSize + (nackRange != -1);

    if (soStart < 0 || soStart > 0xffff || soEnd < 0 || soEnd > 0xffff ||
        (nackRange <= 1 && soEnd < soStart))
        return 0;
    return fixedSize + 4 + (nackRange != -1);
}

int StatusPdu::calculatedSize(bool shortSn) const
{
    if (ackSn < 0 || ackSn >= (1 << (shortSn ? 12 : 18)))
        return 0;
    int size = StatusHeaderSize;
    for (const auto &block : nackBlocks)
    {
        const int blockSize = block.encodedSize(shortSn);
        if (blockSize == 0 || blockSize > MaxStatusSize - size)
            return 0;
        size += blockSize;
    }
    return size;
}

} // namespace rlc
