#include <ext/doctest/doctest.h>

#include <algorithm>
#include <array>
#include <limits>
#include <memory>

#include <lib/rlc/encoder.hpp>

namespace
{
using namespace rlc;
using Bytes = std::vector<uint8_t>;

struct DataVector
{
    bool shortSn;
    ESegmentInfo si;
    int sn;
    int so;
    bool poll;
    Bytes wire;
};
}

TEST_CASE("lib/rlc/codec: UMD headers match TS 38.322 figures in both SN profiles")
{
    const DataVector examples[] = {
        {true, ESegmentInfo::FULL, 0, 0, false, {0x00, 0x81}},
        {false, ESegmentInfo::FULL, 0, 0, false, {0x00, 0x81}},
        {true, ESegmentInfo::FIRST, 63, 0, false, {0x7f, 0x81}},
        {false, ESegmentInfo::FIRST, 4095, 0, false, {0x4f, 0xff, 0x81}},
        {true, ESegmentInfo::LAST, 63, 8, false, {0xbf, 0x00, 0x08, 0x81}},
        {false, ESegmentInfo::LAST, 4095, 0x9101, false, {0x8f, 0xff, 0x91, 0x01, 0x81}},
        {true, ESegmentInfo::MIDDLE, 63, 7, false, {0xff, 0x00, 0x07, 0x81}},
        {false, ESegmentInfo::MIDDLE, 4095, 255, false, {0xcf, 0xff, 0x00, 0xff, 0x81}},
    };
    for (const auto &v : examples)
    {
        CAPTURE(v.shortSn);
        CAPTURE(v.sn);
        for (size_t n = 0; n < v.wire.size(); ++n)
            CHECK(RlcEncoder::DecodeUmd(v.wire.data(), n, v.shortSn) == nullptr);
        std::unique_ptr<UmdPdu> decoded(RlcEncoder::DecodeUmd(v.wire.data(), v.wire.size(), v.shortSn));
        REQUIRE(decoded);
        CHECK(decoded->si == v.si);
        CHECK(decoded->sn == v.sn);
        CHECK(decoded->so == v.so);
        REQUIRE(decoded->size == 1);
        CHECK(decoded->data[0] == 0x81);
        Bytes output(v.wire.size(), 0xab);
        const Bytes before = output;
        CHECK(RlcEncoder::EncodeUmd(output.data(), output.size() - 1, v.shortSn, v.si, v.so, v.sn,
                                    decoded->data, 1) == 0);
        CHECK(output == before);
        CHECK(RlcEncoder::EncodeUmd(output.data(), output.size(), v.shortSn, v.si, v.so, v.sn, decoded->data, 1)
              == static_cast<int>(v.wire.size()));
        CHECK(output == v.wire);
    }
}

TEST_CASE("lib/rlc/codec: AMD headers match fixed TS 38.322 vectors in both profiles")
{
    const DataVector examples[] = {
        {true, ESegmentInfo::FULL, 4095, 0, false, {0x8f, 0xff, 0x81}},
        {true, ESegmentInfo::FIRST, 4095, 0, true, {0xdf, 0xff, 0x81}},
        {true, ESegmentInfo::LAST, 4095, 256, false, {0xaf, 0xff, 0x01, 0x00, 0x81}},
        {true, ESegmentInfo::MIDDLE, 4095, 7, true, {0xff, 0xff, 0x00, 0x07, 0x81}},
        {false, ESegmentInfo::FULL, 262143, 0, false, {0x83, 0xff, 0xff, 0x81}},
        {false, ESegmentInfo::FIRST, 262143, 0, true, {0xd3, 0xff, 0xff, 0x81}},
        {false, ESegmentInfo::LAST, 262143, 256, false, {0xa3, 0xff, 0xff, 0x01, 0x00, 0x81}},
        {false, ESegmentInfo::MIDDLE, 262143, 7, true, {0xf3, 0xff, 0xff, 0x00, 0x07, 0x81}},
    };
    for (const auto &v : examples)
    {
        CAPTURE(v.shortSn);
        CAPTURE(v.sn);
        for (size_t n = 0; n < v.wire.size(); ++n)
            CHECK(RlcEncoder::DecodeAmd(v.wire.data(), n, v.shortSn) == nullptr);
        std::unique_ptr<AmdPdu> decoded(RlcEncoder::DecodeAmd(v.wire.data(), v.wire.size(), v.shortSn));
        REQUIRE(decoded);
        CHECK(decoded->si == v.si);
        CHECK(decoded->p == v.poll);
        CHECK(decoded->sn == v.sn);
        CHECK(decoded->so == v.so);
        REQUIRE(decoded->size == 1);
        CHECK(decoded->data[0] == 0x81);
        Bytes output(v.wire.size(), 0xab);
        const Bytes before = output;
        CHECK(RlcEncoder::EncodeAmd(output.data(), output.size() - 1, v.shortSn, v.si, v.so, v.sn,
                                    decoded->data, 1, v.poll) == 0);
        CHECK(output == before);
        CHECK(RlcEncoder::EncodeAmd(output.data(), output.size(), v.shortSn, v.si, v.so, v.sn,
                                    decoded->data, 1, v.poll) == static_cast<int>(v.wire.size()));
        CHECK(output == v.wire);
    }
}

TEST_CASE("lib/rlc/codec: STATUS ACK, NACK, SO and range use independent octets")
{
    struct Case { bool shortSn; StatusPdu status; Bytes bytes; };
    const Case cases[] = {
        {true, {0xabc, {}}, {0x0a, 0xbc, 0x00}},
        {false, {0x3abcd, {}}, {0x0e, 0xaf, 0x34}},
        {true, {0x145, {{0x12a, -1, -1, -1}, {0x130, 0xff00, 0x0a, 2}}},
         {0x01, 0x45, 0x80, 0x12, 0xa8, 0x13, 0x06, 0xff, 0x00, 0x00, 0x0a, 0x02}},
        {false, {0x3ffff, {{0x12345, -1, -1, -1}, {0x23456, 1, 0xffff, -1}}},
         {0x0f, 0xff, 0xfe, 0x48, 0xd1, 0x60, 0x8d, 0x15, 0x90, 0x00, 0x01, 0xff, 0xff}},
        {true, {5, {{2, -1, -1, 3}}}, {0x00, 0x05, 0x80, 0x00, 0x22, 0x03}},
    };
    for (const auto &v : cases)
    {
        CAPTURE(v.shortSn);
        CAPTURE(v.status.ackSn);
        for (size_t n = 0; n < v.bytes.size(); ++n)
            CHECK(RlcEncoder::DecodeStatus(v.bytes.data(), n, v.shortSn) == nullptr);
        std::unique_ptr<StatusPdu> decoded(RlcEncoder::DecodeStatus(v.bytes.data(), v.bytes.size(), v.shortSn));
        REQUIRE(decoded);
        CHECK(decoded->ackSn == v.status.ackSn);
        REQUIRE(decoded->nackBlocks.size() == v.status.nackBlocks.size());
        for (size_t i = 0; i < v.status.nackBlocks.size(); ++i)
        {
            const auto &a = decoded->nackBlocks[i];
            const auto &b = v.status.nackBlocks[i];
            CHECK(a.nackSn == b.nackSn);
            CHECK(a.soStart == b.soStart);
            CHECK(a.soEnd == b.soEnd);
            CHECK(a.nackRange == b.nackRange);
        }
        Bytes output(v.bytes.size(), 0xcc);
        const Bytes before = output;
        CHECK(v.status.calculatedSize(v.shortSn) == static_cast<int>(v.bytes.size()));
        CHECK(RlcEncoder::EncodeStatus(output.data(), output.size() - 1, v.status, v.shortSn) == 0);
        CHECK(output == before);
        REQUIRE(RlcEncoder::EncodeStatus(output.data(), output.size(), v.status, v.shortSn) > 0);
        CHECK(output == v.bytes);
    }
}

TEST_CASE("lib/rlc/codec: R fields are ignored on reception and invalid lengths are refused")
{
    const uint8_t um[]{0x7f, 0x01, 0xf2};
    std::unique_ptr<UmdPdu> decodedU(RlcEncoder::DecodeUmd(um, 3, false));
    REQUIRE(decodedU);
    CHECK(decodedU->sn == 0xf01);
    const uint8_t am[]{0xcf, 0x00, 0x01, 0xf3};
    std::unique_ptr<AmdPdu> decodedA(RlcEncoder::DecodeAmd(am, 4, false));
    REQUIRE(decodedA);
    CHECK(decodedA->sn == 0x30001);
    const uint8_t status[]{0, 5, 0xff, 0, 0x21};
    std::unique_ptr<StatusPdu> decodedS(RlcEncoder::DecodeStatus(status, 5, true));
    REQUIRE(decodedS);
    CHECK(decodedS->ackSn == 5);
    REQUIRE(decodedS->nackBlocks.size() == 1);
    CHECK(decodedS->nackBlocks[0].nackSn == 2);
    const uint8_t invalidStatus[]{0, 5, 0x80, 0, 0x22, 0};
    CHECK(RlcEncoder::DecodeStatus(invalidStatus, 6, true) == nullptr);
    const uint8_t invalidData[]{0xbf, 0, 0, 0x45};
    CHECK(RlcEncoder::DecodeUmd(invalidData, 4, true) == nullptr);
    const uint8_t invalidCpt[]{0x10, 0, 0};
    CHECK(RlcEncoder::DecodeStatus(invalidCpt, 3, true) == nullptr);
    uint8_t dest[4]{};
    CHECK(RlcEncoder::EncodeAmd(dest, 4, false, ESegmentInfo::FULL, 0, 262144, am, 1, false) == 0);
    CHECK(RlcEncoder::EncodeUmd(dest, 4, true, ESegmentInfo::FIRST, 0, 64, um, 1) == 0);
    CHECK(RlcEncoder::EncodeUmd(dest, 4, true, ESegmentInfo::FULL, 0, 0, um, std::numeric_limits<int>::max()) == 0);
    CHECK(RlcEncoder::DecodeAmd(nullptr, -1, false) == nullptr);
    CHECK(RlcEncoder::DecodeStatus(nullptr, 0, true) == nullptr);
}

TEST_CASE("lib/rlc/codec: STATUS sizes beyond the old stack limit require exact capacity")
{
    StatusPdu status{20001, {}};
    for (int sn = 0; sn < 20000; ++sn)
        status.nackBlocks.push_back({sn, -1, -1, -1});
    const auto size = status.calculatedSize(false);
    REQUIRE(size == 60003);
    Bytes output(size, 0xaa);
    CHECK(RlcEncoder::EncodeStatus(output.data(), size - 1, status, false) == 0);
    CHECK(output.front() == 0xaa);
    REQUIRE(RlcEncoder::EncodeStatus(output.data(), size, status, false) == size);
    std::unique_ptr<StatusPdu> decoded(RlcEncoder::DecodeStatus(output.data(), size, false));
    REQUIRE(decoded);
    CHECK(decoded->ackSn == 20001);
    REQUIRE(decoded->nackBlocks.size() == 20000);
    CHECK(decoded->nackBlocks.back().nackSn == 19999);
}

TEST_CASE("lib/rlc/codec: bounded fixed-seed malformed-input campaign never exceeds the supplied extents")
{
    constexpr uint32_t seed = 0x38'322'021;
    uint32_t random = seed;
    for (int iteration = 0; iteration < 512; ++iteration)
    {
        CAPTURE(seed);
        CAPTURE(iteration);
        Bytes data(iteration % 48);
        for (auto &byte : data)
        {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            byte = static_cast<uint8_t>(random);
        }
        for (bool shortSn : {false, true})
        {
            std::unique_ptr<UmdPdu> u(RlcEncoder::DecodeUmd(data.data(), data.size(), shortSn));
            std::unique_ptr<AmdPdu> a(RlcEncoder::DecodeAmd(data.data(), data.size(), shortSn));
            std::unique_ptr<StatusPdu> s(RlcEncoder::DecodeStatus(data.data(), data.size(), shortSn));
            Bytes output(data.size());
            if (u)
                CHECK(RlcEncoder::EncodeUmd(output.data(), output.size(), shortSn, u->si, u->so, u->sn, u->data, u->size)
                      == static_cast<int>(data.size()));
            if (a)
                CHECK(RlcEncoder::EncodeAmd(output.data(), output.size(), shortSn, a->si, a->so, a->sn, a->data, a->size, a->p)
                      == static_cast<int>(data.size()));
            if (s)
                CHECK(RlcEncoder::EncodeStatus(output.data(), output.size(), *s, shortSn) == static_cast<int>(data.size()));
        }
    }
}
