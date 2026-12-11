#include <ext/doctest/doctest.h>

#include <nr/gnb/ngap/task.hpp>

TEST_CASE("nr/gnb/nas: Requested NSSAI removal preserves every other wire byte")
{
    LogBase log{""};
    auto logger = log.makeUniqueLogger("nr-initial-nas-test");
    // Plain Registration Request, null-scheme SUCI, a two-octet UE security
    // capability, Requested NSSAI (SST 1 then SST 2), an unknown skippable
    // TLV containing an apparent IEI, and the one-octet slicing indication.
    auto bytes = OctetString::FromHex("7e004171000d0199f9070000000000000010f02e0280402f040101010245032f010193");
    const auto before = bytes.toHexString();
    CAPTURE(before);
    CHECK(nr::gnb::extractSliceInfoAndModifyPdu(bytes, *logger) == 1);
    CHECK(bytes.toHexString() == "7E004171000D0199F9070000000000000010F02E02804045032F010193");
}

TEST_CASE("nr/gnb/nas: unselected or unreadable Initial NAS passes through byte for byte")
{
    LogBase log{""};
    auto logger = log.makeUniqueLogger("nr-initial-nas-test");
    for (auto hex : {"7e004171000d0199f9070000000000000010f02e028040", "7e0043", "7e022f04010101027e0041",
                     "7e004171000d0199f907", "7e", "7e004171000d0199f9070000000000000010f02f040101", ""})
    {
        CAPTURE(hex);
        auto packet = OctetString::FromHex(hex);
        auto original = packet.copy();
        CHECK(nr::gnb::extractSliceInfoAndModifyPdu(packet, *logger) == -1);
        CHECK(packet.toHexString() == original.toHexString());
    }
}
