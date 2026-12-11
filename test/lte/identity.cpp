#include <array>
#include <cstdint>
#include <string>

#include <ext/doctest/doctest.h>

#include <lte/common/identity/plmn.hpp>
#include <lte/enb/codec.hpp>

namespace
{

lte::identity::Plmn Plmn(const std::string &mcc, const std::string &mnc)
{
    lte::identity::Plmn plmn;
    plmn.mcc = mcc;
    plmn.mnc = mnc;
    return plmn;
}

} // namespace

TEST_CASE("lte/identity: two- and three-digit MNCs match the reference TBCD bytes")
{
    CHECK(lte::identity::EncodePlmn(Plmn("460", "02")) == std::array<uint8_t, 3>{0x64, 0xF0, 0x20});
    CHECK(lte::identity::EncodePlmn(Plmn("310", "260")) == std::array<uint8_t, 3>{0x13, 0x00, 0x62});

    const auto two = lte::identity::DecodePlmn(std::array<uint8_t, 3>{0x64, 0xF0, 0x20}.data(), 3);
    CHECK(two.mcc == "460");
    CHECK(two.mnc == "02");
    const auto three = lte::identity::DecodePlmn(std::array<uint8_t, 3>{0x13, 0x00, 0x62}.data(), 3);
    CHECK(three.mcc == "310");
    CHECK(three.mnc == "260");
    CHECK(three.toString() == "310/260");
}

TEST_CASE("lte/identity: leading zeroes are preserved and the MNC filler nibble is exact")
{
    CHECK(lte::identity::EncodePlmn(Plmn("001", "01")) == std::array<uint8_t, 3>{0x00, 0xF1, 0x10});
    const auto two = lte::identity::DecodePlmn(std::array<uint8_t, 3>{0x00, 0xF1, 0x10}.data(), 3);
    CHECK(two.mcc == "001");
    CHECK(two.mnc == "01");

    CHECK(lte::identity::EncodePlmn(Plmn("460", "002")) == std::array<uint8_t, 3>{0x64, 0x20, 0x00});
    const auto three = lte::identity::DecodePlmn(std::array<uint8_t, 3>{0x64, 0x20, 0x00}.data(), 3);
    CHECK(three.mcc == "460");
    CHECK(three.mnc == "002");
}

TEST_CASE("lte/identity: malformed MCC or MNC is refused on encode")
{
    CHECK_THROWS_AS(lte::identity::EncodePlmn(Plmn("46", "02")), lte::identity::IdentityError);
    CHECK_THROWS_AS(lte::identity::EncodePlmn(Plmn("4600", "02")), lte::identity::IdentityError);
    CHECK_THROWS_AS(lte::identity::EncodePlmn(Plmn("460", "2")), lte::identity::IdentityError);
    CHECK_THROWS_AS(lte::identity::EncodePlmn(Plmn("460", "0020")), lte::identity::IdentityError);
    CHECK_THROWS_AS(lte::identity::EncodePlmn(Plmn("46x", "02")), lte::identity::IdentityError);
    CHECK_THROWS_AS(lte::identity::EncodePlmn(Plmn("460", "0a")), lte::identity::IdentityError);
}

TEST_CASE("lte/identity: an invalid identity length or BCD nibble is refused on decode")
{
    CHECK_THROWS_AS(lte::identity::DecodePlmn(nullptr, 0), lte::identity::IdentityError);
    const std::array<uint8_t, 3> valid{0x64, 0xF0, 0x20};
    CHECK_THROWS_AS(lte::identity::DecodePlmn(valid.data(), 2), lte::identity::IdentityError);
    CHECK_THROWS_AS(lte::identity::DecodePlmn(valid.data(), 4), lte::identity::IdentityError);

    const std::array<uint8_t, 3> badBcd{0x6A, 0xF0, 0x20};
    CHECK_THROWS_AS(lte::identity::DecodePlmn(badBcd.data(), 3), lte::identity::IdentityError);
    const std::array<uint8_t, 3> badMnc{0x64, 0xA0, 0x20};
    CHECK_THROWS_AS(lte::identity::DecodePlmn(badMnc.data(), 3), lte::identity::IdentityError);
}

TEST_CASE("lte/identity: the eNB S1AP adapter keeps the old bytes and exception type")
{
    for (const auto &plmn : {Plmn("460", "02"), Plmn("310", "260"), Plmn("001", "01"), Plmn("460", "002")})
    {
        CAPTURE(plmn.toString());
        CHECK(lte::enb::s1ap::EncodePlmn(plmn) == lte::identity::EncodePlmn(plmn));
        const auto encoded = lte::identity::EncodePlmn(plmn);
        const auto decoded = lte::enb::s1ap::DecodePlmn(encoded.data(), encoded.size());
        CHECK(decoded.mcc == plmn.mcc);
        CHECK(decoded.mnc == plmn.mnc);
    }

    CHECK_THROWS_AS(lte::enb::s1ap::EncodePlmn(Plmn("46", "02")), lte::enb::s1ap::CodecError);
    CHECK_THROWS_AS(lte::enb::s1ap::DecodePlmn(nullptr, 0), lte::enb::s1ap::CodecError);
}
