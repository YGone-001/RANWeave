#include <ext/doctest/doctest.h>
#include <nr/common/bearer/drb_config.hpp>
#include <nr/common/sdap/qos_rules.hpp>
#include <lib/nas/nas.hpp>
#include <lib/rrc/encode.hpp>

using namespace nr;

TEST_CASE("nr/qos/rules: independently encoded filters select QoS by address family and direction")
{
    const auto initial = sdap::QosRules::Establish(OctetString::FromHex("01000631300101ff09"));
    REQUIRE(initial);
    const auto add = OctetString::FromHex("02002c22210e100a460109ffffffff301150a419"
                                          "22172120010db804000001000000000000000980301150a4190a11");
    CHECK_FALSE(initial->modified(add, platform::ip::Families::IPv4, 17));
    CHECK_FALSE(initial->modified(add, platform::ip::Families::Dual, 0));
    const auto policy = initial->modified(add, platform::ip::Families::Dual, 17);
    REQUIRE(policy);
    const auto v4 = OctetString::FromHex("4500001c00000000401100000a4601020a460109a029a41900080000");
    const auto v6 = OctetString::FromHex("6000000000103c4020010db8040000010000000000001234"
                                         "20010db80400000100000000000000091100000000000000a029a41900080000");
    const auto a = platform::ip::Parse(v4.data(), v4.length());
    const auto b = platform::ip::Parse(v6.data(), v6.length());
    REQUIRE(a);
    REQUIRE(b);
    CHECK(initial->classify(*a, v4, true) == 9);
    CHECK(policy->classify(*a, v4, true) == 17);
    CHECK(policy->classify(*b, v6, true) == 17);
    CHECK(policy->classify(*a, v4, false) == 9);
    auto fragment = *b;
    fragment.fragmented = true;
    CHECK(policy->classify(fragment, v6, true) == 9);
    const auto cleared = policy->modified(OctetString::FromHex("02000140"), platform::ip::Families::Dual, 0);
    REQUIRE(cleared);
    CHECK(cleared->classify(*a, v4, true) == 9);
}

TEST_CASE("nr/qos/rules: overlapping filters preserve precedence and malformed operations are transactional")
{
    const auto initial = sdap::QosRules::Establish(OctetString::FromHex("010003302009"));
    REQUIRE(initial);
    // The remote range is 42008..42010. This rule precedes the default (32).
    const auto add = OctetString::FromHex("02000a21300551a418a41a0a11");
    const auto policy = initial->modified(add, platform::ip::Families::IPv4, 17);
    REQUIRE(policy);
    for (const auto *invalid : {
        "03000a21300551a418a41a0a11", // duplicate precedence
        "03000a21300551a41aa4180b11", // inverted range
        "030006213001ff0b11",       // unknown filter component
        "030006213001ff",           // truncated
        "02000a61300551a418a41a0b11", // duplicate filter ID on add
        "01000140",                 // delete default
        "030003313f11",             // impossible filter extent
        "03000a21300551a418a41a5011" // reserved precedence 80
    })
        CHECK_FALSE(policy->modified(OctetString::FromHex(invalid), platform::ip::Families::IPv4, 17));

    const auto behindDefault = policy->modified(OctetString::FromHex("020003c04011"), platform::ip::Families::IPv4, 17);
    REQUIRE(behindDefault);
    const auto packet = OctetString::FromHex("4500001c00000000401100000a4601020a460109a029a41900080000");
    const auto headers = platform::ip::Parse(packet.data(), packet.length());
    REQUIRE(headers);
    CHECK(policy->classify(*headers, packet, true) == 17);
    CHECK(behindDefault->classify(*headers, packet, true) == 9);
}

TEST_CASE("nr/qos/codec: 5GSM modification flow description has independent create modify delete vectors")
{
    for (const auto *wire : {"2e0100cb790006112041010109", "2e0100cb790006116041010107", "2e0100cb790003114000"})
    {
        const auto source = OctetString::FromHex(wire);
        auto message = nas::DecodeNasMessage(OctetView{source});
        const auto *command = dynamic_cast<const nas::PduSessionModificationCommand *>(message.get());
        REQUIRE(command);
        REQUIRE(command->authorizedQoSFlowDescriptions);
        const auto &description = command->authorizedQoSFlowDescriptions->list;
        REQUIRE(description.size() == 1);
        CHECK(description.front().qfi == 17);
        OctetString encoded;
        nas::EncodeNasMessage(*message, encoded);
        CHECK(encoded.toHexString() == source.toHexString());
    }
}

TEST_CASE("nr/qos/rrc: SDAP change carries one mapped QFI without PDCP or RLC reestablishment")
{
    for (const auto &change : {bearer::FlowUpdate{1, 3, 17, 0}, bearer::FlowUpdate{1, 3, 0, 17}})
    {
        bearer::DataConfig config;
        config.tid = 2;
        config.flowUpdate = change;
        config.nas.push_back(OctetString::FromHex("7e02"));
        const auto encoded = bearer::EncodeDataConfig(config);
        REQUIRE(encoded.length() > 0);
        auto message = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_DL_DCCH_Message>(
            asn_DEF_ASN_RRC_DL_DCCH_Message, encoded), asn_DEF_ASN_RRC_DL_DCCH_Message);
        REQUIRE(message);
        const auto decoded = bearer::DecodeDataConfig(*message->message.choice.c1->choice.rrcReconfiguration);
        REQUIRE(decoded);
        REQUIRE(decoded->flowUpdate);
        CHECK(decoded->flowUpdate->add == change.add);
        CHECK(decoded->flowUpdate->release == change.release);
        CHECK(decoded->add.empty());
        CHECK(decoded->releaseChannels.empty());
        config.flowUpdate->release = config.flowUpdate->add = 17;
        CHECK(bearer::EncodeDataConfig(config).length() == 0);
    }
}

TEST_CASE("nr/qos/sdap: an extra QFI is scoped to this DRB and removed without replacing the entity")
{
    const auto payload = OctetString::FromHex("4500");
    sdap::Entity active({1, 9, 3, 9}, sdap::Header::Present, sdap::Header::Present);
    sdap::Entity sibling({2, 17, 4, 10}, sdap::Header::Present, sdap::Header::Present);
    CHECK_FALSE(active.encode(sdap::Direction::Uplink, 1, 17, payload));
    REQUIRE(active.setAdditionalFlow(17));
    auto data = active.encode(sdap::Direction::Uplink, 1, 17, payload);
    REQUIRE(data);
    CHECK(data->toHexString() == "914500");
    uint8_t actual{};
    REQUIRE(active.decode(sdap::Direction::Uplink, 3, *data, &actual));
    CHECK(actual == 17);
    CHECK_FALSE(sibling.decode(sdap::Direction::Uplink, 3, *data));
    CHECK_FALSE(active.setAdditionalFlow(9));
    REQUIRE(active.setAdditionalFlow(0));
    CHECK_FALSE(active.decode(sdap::Direction::Uplink, 3, *data));
    CHECK(active.encode(sdap::Direction::Uplink, 1, 9, payload));
    CHECK(sibling.encode(sdap::Direction::Uplink, 2, 17, payload));
}
