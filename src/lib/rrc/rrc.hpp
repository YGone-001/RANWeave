#pragma once

namespace rrc
{

enum class RrcChannel
{
    BCCH_BCH,
    BCCH_DL_SCH,
    DL_CCCH,
    DL_DCCH,
    PCCH,
    UL_CCCH,
    UL_CCCH1,
    UL_DCCH,
    SIMULATED_BEARER, // Internal RRC/RLS SAP selector, never a raw wire RRC channel.
};

} // namespace nr::rrc
