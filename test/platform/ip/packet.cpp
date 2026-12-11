#include <ext/doctest/doctest.h>
#include <platform/ip/packet.hpp>
#include <utils/octet_string.hpp>

using namespace platform::ip;

TEST_CASE("platform/ip/packet: IPv4 declared length and IHL bound the packet")
{
    auto bytes = OctetString::FromHex("4500001c00000000401100000a4601020a460109a029a41100080000");
    const auto packet = Parse(bytes.data(), bytes.length());
    REQUIRE(packet);
    CHECK(packet->family == Family::IPv4);
    CHECK(AsIpv4(packet->source) == Ipv4{10, 70, 1, 2});
    CHECK(packet->transportOffset == 20);
    CHECK_FALSE(Parse(bytes.data(), bytes.length() - 1));
    bytes.data()[0] = 0x4f;
    CHECK_FALSE(Parse(bytes.data(), bytes.length()));
}

TEST_CASE("platform/ip/packet: IPv6 bounds a destination extension and leaves fragment data opaque")
{
    auto bytes = OctetString::FromHex("6000000000103c4020010db8000000000000000000000001"
                                      "20010db800000000000000000000000211000000000000001111222200080000");
    const auto packet = Parse(bytes.data(), bytes.length());
    REQUIRE(packet);
    CHECK(packet->family == Family::IPv6);
    CHECK(packet->protocol == 17);
    CHECK(packet->transportOffset == 48);
    CHECK_FALSE(Parse(bytes.data(), 39));
    CHECK_FALSE(Parse(bytes.data(), bytes.length() - 1));
    bytes.data()[41] = 127;
    CHECK_FALSE(Parse(bytes.data(), bytes.length()));
    bytes.data()[6] = 44;
    bytes.data()[41] = 0;
    const auto fragment = Parse(bytes.data(), bytes.length());
    REQUIRE(fragment);
    CHECK(fragment->fragmented);
    bytes.data()[40] = 44;
    CHECK_FALSE(Parse(bytes.data(), bytes.length()));
}

TEST_CASE("platform/ip/packet: dual NAS address encodes an eight-octet IID before IPv4")
{
    const auto bytes = OctetString::FromHex("00112233445566770a460102");
    const auto both = DecodeSessionAddress(Families::Dual, bytes.data(), bytes.length());
    REQUIRE(both);
    CHECK(both->ipv4 == Ipv4{10, 70, 1, 2});
    CHECK(both->iid == Iid{0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77});
    CHECK(IsLinkLocal(LinkLocal(*both->iid)));
    CHECK_FALSE(DecodeSessionAddress(Families::IPv6, bytes.data(), bytes.length()));
    CHECK_FALSE(DecodeSessionAddress(Families::Dual, bytes.data(), bytes.length() - 1));
    CHECK(AllowsNegotiated(Families::Dual, Families::IPv6));
    CHECK_FALSE(AllowsNegotiated(Families::IPv4, Families::Dual));
    CHECK_FALSE(SessionFamilies(4));
}

TEST_CASE("platform/ip/packet: a checked RA binds the cellular prefix for only this session")
{
    const Iid iid{0, 0, 0, 0, 0, 0, 0x12, 0x34};
    SessionAddress session{std::nullopt, iid};
    SessionAddress sibling{std::nullopt, iid};
    auto ra = OctetString::FromHex("6000000000303afffe800000000000000000000000000001fe80000000000000000000000000123486009f4f400000780000000000000000030440c000000e10000007080000000020010db8040000010000000000000000");
    const auto headers = Parse(ra.data(), ra.length());
    REQUIRE(headers);
    auto data = *headers;
    data.icmpType.reset();
    data.source = {0x20, 0x01, 0x0d, 0xb8, 0x04, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    CHECK_FALSE(MatchesSessionEndpoint(session, data, true));
    ra.data()[7] = 64;
    CHECK_FALSE(AcceptDownlink(session, *headers, ra.data(), ra.length()));
    ra.data()[7] = 255;
    REQUIRE(AcceptDownlink(session, *headers, ra.data(), ra.length()));
    CHECK(AcceptDownlink(session, *headers, ra.data(), ra.length()));
    CHECK(MatchesSessionEndpoint(session, data, true));
    CHECK_FALSE(MatchesSessionEndpoint(sibling, data, true));
    data.source[7] = 2;
    CHECK_FALSE(MatchesSessionEndpoint(session, data, true));
    ra.data()[43] ^= 1;
    CHECK_FALSE(AcceptDownlink(session, *headers, ra.data(), ra.length()));
}
