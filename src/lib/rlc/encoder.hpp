#pragma once

#include "utils.hpp"

namespace rlc
{

class RlcEncoder
{
  public:
    static UmdPdu *DecodeUmd(const uint8_t *data, int size, bool shortSn);
    static int EncodeUmd(uint8_t *buffer, int capacity, bool shortSn, ESegmentInfo si, int so, int sn,
                         const uint8_t *data, int size);

    static AmdPdu *DecodeAmd(const uint8_t *data, int size, bool shortSn);
    static int EncodeAmd(uint8_t *buffer, int capacity, bool shortSn, ESegmentInfo si, int so, int sn,
                         const uint8_t *data, int size, bool poll);

    static StatusPdu *DecodeStatus(const uint8_t *data, int size, bool shortSn);
    static int EncodeStatus(uint8_t *buffer, int capacity, const StatusPdu &pdu, bool shortSn);
};

} // namespace rlc
