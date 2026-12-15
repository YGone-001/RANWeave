#include <ext/doctest/doctest.h>
#include <lib/rls/rls_pdu.hpp>
#include <nr/common/bearer/rrc_config.hpp>
#include <nr/common/bearer/rrc_security.hpp>
#include <nr/common/bearer/srb.hpp>
#include <lib/rrc/encode.hpp>

#include <algorithm>
#include <array>
#include <cstring>

using namespace nr;
using namespace nr::bearer;
using rls::BearerDirection;
using rls::SignallingBearer;

TEST_CASE("nr/bearer/transport: exact framing, supported profile and defensive field validation")
{
    const rls::BearerFrame frame{BearerDirection::Downlink, SignallingBearer::Srb1, 0x0102030405060788,
                                 OctetString::FromHex("abcdef")};
    const auto encoded = rls::EncodeBearerFrame(frame);
    CHECK(encoded.toHexString() == "0101010101020304050607880003ABCDEF");
    const auto decoded = rls::DecodeBearerFrame(encoded);
    REQUIRE(decoded);
    CHECK(decoded->epoch == frame.epoch);
    CHECK(decoded->bearer == frame.bearer);
    CHECK(decoded->direction == frame.direction);
    CHECK(decoded->pdu.toHexString() == "ABCDEF");
    for (int i = 0; i < encoded.length(); ++i)
        CHECK_FALSE(rls::DecodeBearerFrame(encoded.subCopy(0, i)));
    for (int i : {0, 1, 2, 3, 12, 13})
    {
        auto wrong = encoded.copy();
        wrong.data()[i] = 255;
        CHECK_FALSE(rls::DecodeBearerFrame(wrong));
    }
    CHECK_FALSE(rls::EncodeBearerFrame({BearerDirection::Downlink, SignallingBearer::Srb0, 0,
                                       OctetString::FromHex("ff")}).length());
    CHECK_FALSE(rls::EncodeBearerFrame({BearerDirection::Uplink, SignallingBearer::Srb1, 1,
                                       OctetString::FromSpare(rls::BearerGrantLimit + 1)}).length());

    rls::RlsHeartBeat legacy{23};
    OctetString ordinary;
    rls::EncodeRlsMessage(legacy, ordinary);
    CHECK(ordinary.length() == 25);
    legacy.bearerProfile = 1;
    OctetString aware;
    rls::EncodeRlsMessage(legacy, aware);
    CHECK(aware.length() == 26);
    CHECK(aware.subCopy(0, 25).toHexString() == ordinary.toHexString());
    auto advertisement = rls::DecodeRlsMessage(OctetView(aware));
    REQUIRE(advertisement);
    CHECK(static_cast<const rls::RlsHeartBeat &>(*advertisement).bearerProfile == 1);
}

TEST_CASE("nr/bearer/runtime: TM exact CCCH, epoch and peer direction, event-driven wake")
{
    Srb ue(SignallingBearer::Srb0, BearerDirection::Uplink, 3);
    Srb gnb(SignallingBearer::Srb0, BearerDirection::Downlink, 3);
    const auto ccch = OctetString::FromHex("1256aa098801");
    REQUIRE(ue.submit(ccch));
    CHECK_FALSE(ue.deadline());
    unsigned frames{};
    ue.drive(1, [&](rls::BearerFrame &&frame) {
        ++frames;
        CHECK(frame.pdu.toHexString() == ccch.toHexString());
        REQUIRE(gnb.receive(std::move(frame), 1));
    });
    CHECK(frames == 1);
    const auto received = gnb.takeSdu();
    REQUIRE(received);
    CHECK(received->toHexString() == ccch.toHexString());
    CHECK_FALSE(gnb.takeSdu());
    CHECK_FALSE(gnb.receive({BearerDirection::Uplink, SignallingBearer::Srb0, 2, ccch.copy()}, 2));
    CHECK_FALSE(gnb.receive({BearerDirection::Downlink, SignallingBearer::Srb0, 3, ccch.copy()}, 2));
    CHECK_FALSE(gnb.receive({BearerDirection::Uplink, SignallingBearer::Srb1, 3, ccch.copy()}, 2));
    CHECK_FALSE(gnb.receive({BearerDirection::Uplink, SignallingBearer::Srb0, 3, {}}, 2));

    Wake wake;
    CHECK_FALSE(wake.arm(std::nullopt, 0));
    const auto late = wake.arm(50, 10);
    REQUIRE(late);
    CHECK(late->second == 40);
    CHECK_FALSE(wake.arm(55, 11));
    const auto early = wake.arm(15, 11);
    REQUIRE(early);
    CHECK(early->second == 4);
    CHECK_FALSE(wake.consume(late->first));
    CHECK(wake.consume(early->first));
    CHECK_FALSE(wake.consume(early->first));
}

TEST_CASE("nr/bearer/config: actual ASN RRCSetup validates the single SRB1 and default mapping")
{
    auto setup = asn::WrapUnique(asn::New<ASN_RRC_RRCSetup_IEs>(), asn_DEF_ASN_RRC_RRCSetup_IEs);
    REQUIRE(WriteInitialSrb1(*setup));
    CHECK(HasInitialSrb1(*setup));
    auto encoded = rrc::encode::EncodeS(asn_DEF_ASN_RRC_RRCSetup_IEs, setup.get());
    auto decoded = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_RRCSetup_IEs>(asn_DEF_ASN_RRC_RRCSetup_IEs, encoded),
                                   asn_DEF_ASN_RRC_RRCSetup_IEs);
    REQUIRE(decoded);
    CHECK(HasInitialSrb1(*decoded));
    asn::SetOctetString(decoded->masterCellGroup, OctetString::FromHex("ff"));
    CHECK_FALSE(HasInitialSrb1(*decoded));
}

TEST_CASE("nr/bearer/security: transactional initial integrity and COUNT continuity through pending retry")
{
    constexpr auto profile = pdcp::Profile::Srb12;
    const security::Identity id{9, security::BearerClass::Signalling, 1, security::Direction::Downlink};
    const auto key = security::RootKey{0xa0, 0xb1, 0x19};
    auto dormantTx = security::Context::Create(id, {}, nullptr, nullptr);
    auto dormantRx = security::Context::Create(id, {}, nullptr, nullptr);
    REQUIRE(dormantTx);
    REQUIRE(dormantRx);
    bool accept = false;
    std::vector<pdcp::Bytes> attempts;
    pdcp::Tx tx(profile, std::move(*dormantTx), [&](const auto &wire) {
        attempts.push_back(wire);
        return accept;
    });
    std::vector<uint32_t> deliveries;
    pdcp::Rx rx({profile, std::nullopt, 1024}, std::move(*dormantRx),
                [&](uint32_t count, const auto &) { deliveries.push_back(count); });

    const auto bootstrap = OctetString::FromHex("9b6a");
    REQUIRE(tx.submit(bootstrap.data(), bootstrap.length()) == pdcp::TxResult::Pending);
    auto integrity = MakeContext(key, id, Srb::Protection::Integrity);
    REQUIRE(integrity);
    REQUIRE(tx.promote(std::move(*integrity)));
    CHECK_FALSE(integrity->valid());
    accept = true;
    REQUIRE(tx.retry());
    CHECK(attempts[0] == attempts[1]);
    CHECK(tx.nextCount() == 1);
    CHECK(rx.receive(attempts[1].data(), attempts[1].size(), 0) == pdcp::RxResult::Accepted);

    const auto cmd = EncodeSecurityCommand(2);
    REQUIRE(cmd.length());
    REQUIRE(tx.submit(cmd.data(), cmd.length()) == pdcp::TxResult::Submitted);
    auto changed = attempts.back();
    changed.back() ^= 1;
    auto candidate = MakeContext(key, id, Srb::Protection::Integrity);
    REQUIRE(candidate);
    CHECK(rx.receiveActivatingSrb(changed.data(), changed.size(), 1, std::move(*candidate)) ==
          pdcp::RxResult::IntegrityFailure);
    CHECK(rx.state().deliver == 1);
    CHECK(candidate->valid());
    const auto &wire = attempts.back();
    auto peek = PeekSecurityCommand(OctetString::FromArray(wire.data(), wire.size()));
    REQUIRE(peek);
    CHECK(peek->supported);
    CHECK(peek->transaction == 2);
    REQUIRE(rx.receiveActivatingSrb(wire.data(), wire.size(), 2, std::move(*candidate)) == pdcp::RxResult::Accepted);
    CHECK_FALSE(candidate->valid());
    CHECK(rx.state().deliver == 2);

    auto wrong = MakeContext({0x9}, id, Srb::Protection::Full);
    auto stale = MakeContext(key, {8, id.bearerClass, id.radioBearer, id.direction}, Srb::Protection::Full);
    CHECK_FALSE(rx.promote(std::move(*wrong)));
    CHECK_FALSE(tx.promote(std::move(*stale)));
    REQUIRE(rx.promote(std::move(*MakeContext(key, id, Srb::Protection::Full))));
    REQUIRE(tx.promote(std::move(*MakeContext(key, id, Srb::Protection::Full))));
    REQUIRE(tx.submit(bootstrap.data(), bootstrap.length()) == pdcp::TxResult::Submitted);
    CHECK(rx.receive(attempts.back().data(), attempts.back().size(), 2) == pdcp::RxResult::Accepted);
    CHECK(deliveries == std::vector<uint32_t>{0, 1, 2});
    tx.release();
    rx.release();
    CHECK_FALSE(tx.promote(std::move(*MakeContext(key, id, Srb::Protection::Full))));
    CHECK_FALSE(rx.promote(std::move(*MakeContext(key, id, Srb::Protection::Full))));
}


TEST_CASE("nr/bearer/security: prior AS root cannot start a new COUNT sequence")
{
    AsKeyHistory process;
    const security::RootKey key{0x0d, 0xa1, 0x88};
    AsKey first(key);
    const auto digest = process.unused(first);
    REQUIRE(digest);
    process.spend(*digest);
    first.clear();
    CHECK_FALSE(process.unused(first));
    CHECK_FALSE(process.unused(AsKey(key)));
    CHECK(process.unused(AsKey({0x0d, 0xa1, 0x89})));
}

namespace
{

// Narrow test-only peek: AsKey is standard layout with its RootKey as the first member. memcpy reads only the object
// representation of that root to confirm it is zeroized; it never exposes the secret through a production accessor.
std::array<uint8_t, 32> RawAsKeyBytes(const AsKey &key)
{
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), static_cast<const void *>(&key), out.size());
    return out;
}

bool AllZero(const std::array<uint8_t, 32> &bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t value) { return value == 0; });
}

} // namespace

TEST_CASE("nr/bearer/as-key: move, clear and destruction retire the initial root and wipe its bytes")
{
    const security::RootKey root{0x11, 0x22, 0x33, 0x44, 0x55};
    AsKey a(root);
    REQUIRE(a.get());
    CHECK(*a.get() == root);
    CHECK_FALSE(AllZero(RawAsKeyBytes(a)));

    AsKey b(std::move(a));
    CHECK_FALSE(a.get());                // moved-from source invalidated
    CHECK(AllZero(RawAsKeyBytes(a)));    // moved-from root zeroized
    REQUIRE(b.get());
    CHECK(*b.get() == root);

    AsKey c;
    CHECK_FALSE(c.get());
    c = std::move(b);
    CHECK_FALSE(b.get());
    CHECK(AllZero(RawAsKeyBytes(b)));
    REQUIRE(c.get());
    CHECK(*c.get() == root);

    c.clear();
    CHECK_FALSE(c.get());
    CHECK(AllZero(RawAsKeyBytes(c)));    // cleared root zeroized
    c.clear();                           // idempotent
    CHECK_FALSE(c.get());
}

TEST_CASE("nr/bearer/as-history: digest-only reuse protection fails closed at capacity")
{
    AsKeyHistory history;
    const security::RootKey root{0x0d, 0xa1, 0x88};
    auto digest = history.unused(AsKey(root));
    REQUIRE(digest);
    // The history stores a digest, never the original root bytes.
    CHECK_FALSE(std::equal(digest->begin(), digest->end(), root.begin()));
    history.spend(*digest);
    CHECK_FALSE(history.unused(AsKey(root)));           // same root is spent
    CHECK(history.unused(AsKey({0x0d, 0xa1, 0x89})));   // a fresh root is accepted

    AsKeyHistory full;
    for (uint32_t i = 0; i < 65536; ++i)
    {
        AsKeyHistory::Digest spent{};
        spent[0] = static_cast<uint8_t>(i);
        spent[1] = static_cast<uint8_t>(i >> 8);
        spent[2] = static_cast<uint8_t>(i >> 16);
        spent[3] = 0xA5;
        spent[4] = 0x5A;
        spent[31] = static_cast<uint8_t>(i >> 24);
        full.spend(spent);
    }
    CHECK_FALSE(full.unused(AsKey({0x77, 0x88})));      // exhaustion fails closed, never reuses
}

TEST_CASE("nr/bearer/srb-epoch: an old epoch cannot enter a newer signalling bearer")
{
    Srb tx(SignallingBearer::Srb0, BearerDirection::Uplink, 5);
    Srb oldRx(SignallingBearer::Srb0, BearerDirection::Downlink, 5);
    Srb newRx(SignallingBearer::Srb0, BearerDirection::Downlink, 6);
    const auto ccch = OctetString::FromHex("1256aa098801");
    REQUIRE(tx.submit(ccch));
    std::vector<OctetString> wires;
    tx.drive(1, [&](rls::BearerFrame &&frame) { wires.push_back(rls::EncodeBearerFrame(frame)); });
    REQUIRE(wires.size() == 1);

    // The genuine old-epoch frame is accepted only by the old bearer.
    auto stale = *rls::DecodeBearerFrame(wires[0]);
    CHECK_FALSE(newRx.receive(std::move(stale), 1)); // epoch 5 rejected by epoch 6
    CHECK_FALSE(newRx.takeSdu());
    auto current = *rls::DecodeBearerFrame(wires[0]);
    REQUIRE(oldRx.receive(std::move(current), 1));
    auto received = oldRx.takeSdu();
    REQUIRE(received);
    CHECK(received->toHexString() == ccch.toHexString());
}
