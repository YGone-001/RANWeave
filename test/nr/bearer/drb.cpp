#include <asn/rrc/ASN_RRC_RRCReconfigurationComplete.h>
#include <ext/doctest/doctest.h>
#include <lib/rrc/encode.hpp>
#include <nr/common/bearer/drb_config.hpp>

using namespace nr;

TEST_CASE("nr/sdap/default-flow: independently specified UL and DL headers and exact QoS rules")
{
    const sdap::Entity sdap({7, 17, 3, 11}, sdap::Header::Present, sdap::Header::Present);
    const auto payload = OctetString::FromHex("4500112233");
    const auto uplink = sdap.encode(sdap::Direction::Uplink, 7, 17, payload);
    const auto downlink = sdap.encode(sdap::Direction::Downlink, 7, 17, payload);
    REQUIRE(uplink);
    REQUIRE(downlink);
    CHECK(uplink->toHexString() == "914500112233");
    CHECK(downlink->toHexString() == "114500112233");
    const auto reservedUl = sdap.decode(sdap::Direction::Uplink, 3, OctetString::FromHex("d14500112233"));
    REQUIRE(reservedUl);
    CHECK(reservedUl->toHexString() == payload.toHexString());
    CHECK_FALSE(sdap.encode(sdap::Direction::Uplink, 8, 17, payload));
    CHECK_FALSE(sdap.encode(sdap::Direction::Downlink, 7, 9, payload));
    CHECK_FALSE(sdap.decode(sdap::Direction::Uplink, 2, *uplink));
    CHECK_FALSE(sdap.decode(sdap::Direction::Uplink, 3, *downlink));
    CHECK_FALSE(sdap.decode(sdap::Direction::Downlink, 3, OctetString::FromHex("514500")));
    CHECK(sdap::DefaultQfi(OctetString::FromHex("010006313001012011")) == 17);
    CHECK_FALSE(sdap::DefaultQfi(OctetString::FromHex("010006313001012051")));
    CHECK_FALSE(sdap::DefaultQfi(OctetString::FromHex("010005313001012011")));
    CHECK_FALSE(sdap::DefaultQfi(OctetString::FromHex("010006313001022011")));
}

TEST_CASE("nr/bearer/drb: protection, fragmentation, generation fencing and independent sibling")
{
    bearer::UpKeys keys;
    security::RootKey root{0x01, 0x42, 0x19};
    REQUIRE(keys.establish(root, 7));
    CHECK_FALSE(keys.establish(root, 8));
    CHECK_FALSE(keys.context(3, security::Direction::Uplink, 8));
    const bearer::Binding a{{7, 17, 3, 11}, 7, 21};
    const bearer::Binding b{{8, 9, 4, 12}, 7, 22};
    bearer::Drb tx(a, rls::BearerDirection::Uplink, keys);
    bearer::Drb rx(a, rls::BearerDirection::Downlink, keys);
    bearer::Drb sibling(b, rls::BearerDirection::Downlink, keys);
    const auto ip = OctetString::FromHex("4500002700000000401100000a4601020a460109a029a41100130000aabbccddeeffaabbccddee");

    CHECK_FALSE(tx.submit(7, 17, 20, ip));
    CHECK_FALSE(tx.submit(8, 17, 21, ip));
    CHECK_FALSE(tx.submit(7, 9, 21, ip));
    CHECK_FALSE(tx.submit(7, 17, 21, OctetString::FromHex("600000")));
    REQUIRE(tx.submit(7, 17, 21, ip));
    std::vector<OctetString> frames;
    tx.drive(1, [&](auto &&frame) { frames.push_back(rls::EncodeBearerFrame(frame)); });
    REQUIRE(frames.size() == 2);
    auto decode = [&](size_t i) { return *rls::DecodeBearerFrame(frames.at(i)); };

    auto stale = decode(0);
    --stale.generation;
    CHECK(rx.receive(std::move(stale), 2) == pdcp::RxResult::Invalid);
    CHECK(sibling.receive(decode(0), 2) == pdcp::RxResult::Invalid);
    CHECK(rx.receive(decode(1), 2) == pdcp::RxResult::Accepted);
    CHECK_FALSE(rx.takeIp());
    CHECK(rx.receive(decode(0), 3) == pdcp::RxResult::Accepted);
    auto delivered = rx.takeIp();
    REQUIRE(delivered);
    CHECK(delivered->toHexString() == ip.toHexString());
    rx.receive(decode(0), 4);
    rx.receive(decode(1), 4);
    CHECK_FALSE(rx.takeIp());

    keys.clear();
    CHECK_FALSE(keys.context(3, security::Direction::Uplink, 7));
    CHECK(keys.establish(root, 9));
}

TEST_CASE("nr/bearer/drb-config: UPER add and release lists carry distinct radio, PDU and QoS identities")
{
    const auto decode = [](const OctetString &wire) {
        auto pdu = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_DL_DCCH_Message>(asn_DEF_ASN_RRC_DL_DCCH_Message, wire),
                                   asn_DEF_ASN_RRC_DL_DCCH_Message);
        REQUIRE(pdu);
        REQUIRE(pdu->message.present == ASN_RRC_DL_DCCH_MessageType_PR_c1);
        REQUIRE(pdu->message.choice.c1->present == ASN_RRC_DL_DCCH_MessageType__c1_PR_rrcReconfiguration);
        return bearer::DecodeDataConfig(*pdu->message.choice.c1->choice.rrcReconfiguration);
    };

    bearer::DataConfig addition{2, {{7, 17, 3, 11}, {8, 9, 4, 12}}, {}, {}, {}};
    addition.nas.push_back(OctetString::FromHex("7e022233"));
    const auto add = decode(bearer::EncodeDataConfig(addition));
    REQUIRE(add);
    REQUIRE(add->add.size() == 2);
    CHECK(add->tid == 2);
    CHECK(add->add[0].session == 7);
    CHECK(add->add[0].flow == 17);
    CHECK(add->add[0].bearer == 3);
    CHECK(add->add[0].channel == 11);
    REQUIRE(add->nas.size() == 1);
    CHECK(add->nas.front().toHexString() == "7E022233");

    const bearer::DataConfig release{3, {}, {3}, {}, {11}};
    const auto remove = decode(bearer::EncodeDataConfig(release));
    REQUIRE(remove);
    CHECK(remove->release == release.release);
    CHECK(remove->releaseChannels == release.releaseChannels);
    CHECK_FALSE(bearer::EncodeDataConfig({0, {{7, 17, 3, 3}}, {}, {}, {}}).length());
    CHECK_FALSE(bearer::EncodeDataConfig({0, {{7, 17, 3, 11}, {8, 9, 4, 11}}, {}, {}, {}}).length());
    CHECK_FALSE(bearer::EncodeDataConfig({0, {}, {3}, {}, {}}).length());
    CHECK_FALSE(bearer::EncodeDataConfig({0, {}, {3, 4}, {}, {11, 11}}).length());
    auto complete = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_UL_DCCH_Message>(
        asn_DEF_ASN_RRC_UL_DCCH_Message, bearer::EncodeDataConfigComplete(3)), asn_DEF_ASN_RRC_UL_DCCH_Message);
    REQUIRE(complete);
    const auto *result = complete->message.choice.c1->choice.rrcReconfigurationComplete;
    REQUIRE(result);
    CHECK(result->rrc_TransactionIdentifier == 3);
    CHECK(bearer::ValidDataConfigComplete(*result));
    CHECK_FALSE(bearer::EncodeDataConfigComplete(4).length());
}

TEST_CASE("nr/pdcp/drb-sdap: independent AES vectors keep exactly one authenticated clear SDAP octet")
{
    bearer::UpKeys keys;
    REQUIRE(keys.establish(security::RootKey{0x01, 0x42, 0x19}, 7));
    for (const auto direction : {security::Direction::Uplink, security::Direction::Downlink})
    {
        const auto uplink = direction == security::Direction::Uplink;
        const auto sdu = OctetString::FromHex(uplink ? "914500123456" : "114500123456");
        // Python HMAC over FC 0x69, algorithm types 5 and 6, then OpenSSL CMAC and CTR.
        const auto expected = OctetString::FromHex(uplink ? "800091A2F1A265FD35D7F6F7" : "800011E41937360FA6DFE3F0");
        pdcp::Bytes transmitted;
        pdcp::Tx tx(pdcp::Profile::Drb12, keys.context(3, direction, 7).value(),
                    [&](const auto &pdu) { transmitted = pdu; return true; }, pdcp::SdapHeader::Present);
        CHECK(tx.submit(sdu.data(), sdu.length()) == pdcp::TxResult::Submitted);
        CHECK(OctetString::FromArray(transmitted.data(), transmitted.size()).toHexString() == expected.toHexString());
        pdcp::Bytes delivered;
        pdcp::Rx rx({pdcp::Profile::Drb12, 100, 1024, pdcp::SdapHeader::Present},
                    keys.context(3, direction, 7).value(),
                    [&](uint32_t count, const auto &pdu) { CHECK(count == 0); delivered = pdu; });
        for (const size_t offset : {size_t{2}, size_t{3}, size_t{11}})
        {
            auto corrupt = expected.copy();
            corrupt.data()[offset] ^= 1;
            CHECK(rx.receive(corrupt.data(), corrupt.length(), 1) == pdcp::RxResult::IntegrityFailure);
            CHECK(rx.state().next == 0);
            CHECK(delivered.empty());
        }
        CHECK(rx.receive(expected.data(), expected.length(), 2) == pdcp::RxResult::Accepted);
        CHECK(OctetString::FromArray(delivered.data(), delivered.size()).toHexString() == sdu.toHexString());
    }
}

TEST_CASE("nr/bearer/drb: identity exhaustion refuses a whole batch and preserves active COUNT")
{
    bearer::DrbIdentitySpace ids;
    CHECK_FALSE(ids.reserve(30));
    CHECK_FALSE(ids.reserve(0));
    const auto active = ids.reserve(1);
    REQUIRE(active == 1);

    bearer::UpKeys keys;
    REQUIRE(keys.establish(security::RootKey{0x01, 0x42, 0x19}, 7));
    {
        const bearer::Binding binding{{7, 17, *active, 32}, 7, *active};
        bearer::Drb tx(binding, rls::BearerDirection::Uplink, keys);
        bearer::Drb rx(binding, rls::BearerDirection::Downlink, keys);
        const auto ip = OctetString::FromHex("4500001c000000004011642d0a4601020a460109a029a41100080000");
        auto transfer = [&](pdcp::Tick tick, uint8_t count) {
            REQUIRE(tx.submit(7, 17, *active, ip));
            bool firstSeen = false;
            tx.drive(tick, [&](auto &&frame) {
                CHECK(frame.drb == *active);
                CHECK(frame.generation == *active);
                REQUIRE(frame.pdu.length() >= 4);
                // AM12 first segment has a two-byte header; the next two bytes are the PDCP12 data header.
                if ((frame.pdu.data()[0] & 0x30) == 0x10)
                {
                    firstSeen = true;
                    CHECK(frame.pdu.data()[2] == 0x80);
                    CHECK(frame.pdu.data()[3] == count);
                }
                CHECK(rx.receive(std::move(frame), tick) == pdcp::RxResult::Accepted);
            });
            CHECK(firstSeen);
            const auto delivered = rx.takeIp();
            REQUIRE(delivered);
            CHECK(delivered->toHexString() == ip.toHexString());
        };
        transfer(1, 0);

        CHECK(ids.reserve(27) == 2);
        CHECK_FALSE(ids.reserve(2));
        CHECK(ids.reserve(1) == 29);
        CHECK_FALSE(ids.reserve(1));
        CHECK_FALSE(ids.reserve(2));
        transfer(2, 1);
    }
    keys.clear();
    CHECK_FALSE(keys.context(*active, security::Direction::Uplink, 7));
    CHECK_FALSE(keys.context(29, security::Direction::Uplink, 7));
}

TEST_CASE("nr/bearer/up-keys: clear and move retire directional UP keys and cannot be re-established in place")
{
    bearer::UpKeys keys;
    CHECK_FALSE(keys.context(3, security::Direction::Uplink, 7));
    const security::RootKey root{0x01, 0x42, 0x19};
    REQUIRE(keys.establish(root, 7));
    CHECK_FALSE(keys.establish(root, 8)); // already established
    REQUIRE(keys.context(3, security::Direction::Uplink, 7));
    REQUIRE(keys.context(3, security::Direction::Downlink, 7));
    CHECK_FALSE(keys.context(3, security::Direction::Uplink, 8)); // wrong epoch

    bearer::UpKeys moved(std::move(keys));
    REQUIRE(moved.context(3, security::Direction::Uplink, 7));
    CHECK_FALSE(keys.context(3, security::Direction::Uplink, 7)); // moved-from cleared
    moved.clear();
    CHECK_FALSE(moved.context(3, security::Direction::Uplink, 7));
    REQUIRE(moved.establish(root, 9)); // reusable after clear with a new epoch
}

TEST_CASE("nr/bearer/drb-epoch: identical DRB identity under a new epoch is fenced by the radio epoch")
{
    // Same PSI, DRB, LCID and generation; only the radio epoch and the AS keys differ.
    const security::RootKey root{0x31, 0x41, 0x59};
    bearer::UpKeys oldKeys;
    bearer::UpKeys newKeys;
    REQUIRE(oldKeys.establish(root, 7));
    REQUIRE(newKeys.establish(root, 9));

    const bearer::Binding oldBinding{{7, 17, 3, 11}, 7, 21};
    bearer::Binding newBinding = oldBinding;
    newBinding.epoch = 9;

    bearer::Drb tx(oldBinding, rls::BearerDirection::Uplink, oldKeys);
    bearer::Drb rxOld(oldBinding, rls::BearerDirection::Downlink, oldKeys);
    bearer::Drb rxNew(newBinding, rls::BearerDirection::Downlink, newKeys);

    const auto ip = OctetString::FromHex("4500002700000000401100000a4601020a460109a029a41100130000aabbccddeeffaabbccddee");
    REQUIRE(tx.submit(7, 17, 21, ip));
    std::vector<OctetString> frames;
    tx.drive(1, [&](auto &&frame) { frames.push_back(rls::EncodeBearerFrame(frame)); });
    REQUIRE(!frames.empty());

    for (const auto &wire : frames)
    {
        auto oldFrame = *rls::DecodeBearerFrame(wire);
        CHECK(oldFrame.epoch == 7);
        CHECK(oldFrame.drb == 3);
        CHECK(oldFrame.lcid == 11);
        CHECK(oldFrame.generation == 21);
        // The new-epoch receiver rejects the old epoch even though every other identity field matches.
        CHECK(rxNew.receive(std::move(oldFrame), 2) == pdcp::RxResult::Invalid);
    }
    auto stillOld = *rls::DecodeBearerFrame(frames.front());
    CHECK(rxOld.receive(std::move(stillOld), 3) == pdcp::RxResult::Accepted);

    // Within one epoch, every other mismatched identity field is still refused independently.
    bearer::Drb probe(oldBinding, rls::BearerDirection::Downlink, oldKeys);
    auto wrongGeneration = *rls::DecodeBearerFrame(frames.front());
    wrongGeneration.generation = 99;
    CHECK(probe.receive(std::move(wrongGeneration), 10) == pdcp::RxResult::Invalid);
    auto wrongLcid = *rls::DecodeBearerFrame(frames.front());
    wrongLcid.lcid ^= 1;
    CHECK(probe.receive(std::move(wrongLcid), 10) == pdcp::RxResult::Invalid);
    auto wrongDirection = *rls::DecodeBearerFrame(frames.front());
    wrongDirection.direction = rls::BearerDirection::Downlink; // genuine uplink frames must not arrive as downlink
    CHECK(probe.receive(std::move(wrongDirection), 10) == pdcp::RxResult::Invalid);
    auto wrongBearer = *rls::DecodeBearerFrame(frames.front());
    wrongBearer.bearer = rls::SignallingBearer::Srb0;
    CHECK(probe.receive(std::move(wrongBearer), 10) == pdcp::RxResult::Invalid);
    auto exact = *rls::DecodeBearerFrame(frames.front());
    CHECK(probe.receive(std::move(exact), 10) == pdcp::RxResult::Accepted);
}
