#include <ext/doctest/doctest.h>

#include <array>
#include <memory>

#include <lib/rlc/encoder.hpp>
#include <lib/rlc/rlc.hpp>

using namespace rlc;

TEST_CASE("lib/rlc/codec: UMD six-bit SN and segment fields match independent wire bytes")
{
    std::array<uint8_t, 8> encoded{};
    uint8_t payload[]{0x31, 0x32};
    REQUIRE(RlcEncoder::EncodeUmd(encoded.data(), static_cast<int>(encoded.size()), true, ESegmentInfo::MIDDLE, 0x0102, 0x3e, payload, 2) == 5);
    CHECK(encoded[0] == 0xfe);
    uint8_t wire[]{0xfe, 0x01, 0x02, 0x31, 0x32};
    std::unique_ptr<UmdPdu> received(RlcEncoder::DecodeUmd(wire, 5, true));
    REQUIRE(received);
    CHECK(received->sn == 62);
    CHECK(received->so == 258);
    CHECK(received->size == 2);
}

TEST_CASE("lib/rlc/codec: STATUS requires a complete fixed header")
{
    // Deliberately allocate the physical header, then supply only its prefix.
    // The reader must respect the provided extent regardless of storage size.
    uint8_t storage[]{0x00, 0x01, 0x00};
    std::unique_ptr<StatusPdu> received(RlcEncoder::DecodeStatus(storage, 1, true));
    CHECK_FALSE(received);
}

TEST_CASE("lib/rlc/timer: start at zero and expire exactly at the deadline")
{
    RlcTimer timer(25);
    timer.start(0);
    CHECK(timer.isRunning());
    CHECK_FALSE(timer.cycle(24));
    CHECK(timer.cycle(25));
    CHECK_FALSE(timer.isRunning());
}
