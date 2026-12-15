#include "fixture.hpp"

#include <ext/doctest/doctest.h>
#include <limits>

using namespace nr::pdcp;
using namespace nr::pdcp::testing;
using nr::security::Direction;

namespace
{

using Delivery = std::pair<uint32_t, Bytes>;

RxResult Receive(Rx &rx, const Bytes &wire, Tick now = 0)
{
    return rx.receive(wire.data(), wire.size(), now);
}

} // namespace

TEST_CASE("nr/pdcp/entity: independent complete PDUs separate direction, domain, bearer and COUNT")
{
    struct Vector { Profile profile; Direction direction; uint8_t bearer; uint32_t start; const char *wire; };
    const Vector vectors[] = {
        {Profile::Srb12, Direction::Downlink, 1, 0, "0000a7ff51695656c1a1fb0ba3"},
        {Profile::Drb12, Direction::Uplink, 1, 0, "800046e279d6e6692bd74b4bf8"},
        {Profile::Drb12, Direction::Downlink, 1, 0, "80000624fb8a28d1905e13cc96"},
        {Profile::Drb12, Direction::Uplink, 1, 0x1000, "8000543f43aa0a43a6a1da175a"},
        {Profile::Drb18, Direction::Downlink, 32, 0x3ffff, "83ffff55986ee594d86cf285c69b"},
        {Profile::Drb18, Direction::Downlink, 32, 0x40000, "800000a4502551958153be860072"},
        {Profile::Drb12, Direction::Uplink, 1, 0xffffffff, "8fff553e4e602a4b2ac2eae97f"},
    };
    const auto plain = Hex("1098ab760000d5");
    for (const auto &vector : vectors)
    {
        const auto wire = Hex(vector.wire);
        unsigned submitted = 0;
        Tx tx(vector.profile, FixtureContext(vector.profile, vector.direction, vector.bearer), [&](const Bytes &pdu) {
            ++submitted;
            CHECK(pdu == wire);
            return true;
        });
        std::vector<Delivery> deliveries;
        Rx rx({vector.profile, 5, 1024}, FixtureContext(vector.profile, vector.direction, vector.bearer),
              [&](uint32_t count, const Bytes &bytes) { deliveries.emplace_back(count, bytes); });
        StateSeed::Set(tx, vector.start);
        StateSeed::Set(rx, vector.start);
        CHECK(tx.submit(plain.data(), plain.size()) == TxResult::Submitted);
        CHECK(submitted == 1);
        CHECK(Receive(rx, wire) == RxResult::Accepted);
        CHECK(deliveries == std::vector<Delivery>{{vector.start, plain}});
        CHECK(tx.nextCount() == uint64_t{vector.start} + 1);
        CHECK(rx.state().deliver == tx.nextCount());
        if (vector.start == 0xffffffff)
        {
            CHECK(tx.nextCount() == CountLimit);
            CHECK(tx.submit(plain.data(), plain.size()) == TxResult::Exhausted);
            CHECK(submitted == 1);
            CHECK(Receive(rx, wire) == RxResult::CountOutOfRange);
        }
        else
            CHECK(Receive(rx, wire) == RxResult::Stale);
    }
}

TEST_CASE("nr/pdcp/entity: failed security leaves reorder, delivery and next COUNT untouched")
{
    constexpr auto profile = Profile::Drb12;
    const auto plain = Hex("1098ab760000d5");
    const auto correct = Hex("800046e279d6e6692bd74b4bf8");
    const auto wrongCount = Hex("8000543f43aa0a43a6a1da175a");
    auto changedPayload = correct;
    changedPayload[3] ^= 0x80;
    auto changedTag = correct;
    changedTag.back() ^= 1;
    auto changedHeader = correct;
    changedHeader[0] ^= 0x20;
    auto truncated = correct;
    truncated.resize(6);

    const auto noDelivery = [](uint32_t, const Bytes &) { FAIL("unverified data was delivered"); };
    Rx wrongCipher({profile, 5, 128}, FixtureContext(profile, Direction::Uplink, 1, 1, 1), noDelivery);
    Rx wrongIntegrity({profile, 5, 128}, FixtureContext(profile, Direction::Uplink, 1, 1, 0, 1), noDelivery);
    Rx wrongIdentity({profile, 5, 128}, FixtureContext(profile, Direction::Uplink, 2), noDelivery);
    Rx wrongDirection({profile, 5, 128}, FixtureContext(profile, Direction::Downlink), noDelivery);
    for (Rx *rx : {&wrongCipher, &wrongIntegrity, &wrongIdentity, &wrongDirection})
    {
        CHECK(Receive(*rx, correct) == RxResult::IntegrityFailure);
        CHECK(rx->state().next == 0);
    }

    std::vector<Delivery> deliveries;
    Rx rx({profile, 5, 128}, FixtureContext(profile, Direction::Uplink),
          [&](uint32_t count, const Bytes &pdu) { deliveries.emplace_back(count, pdu); });
    for (const auto &wire : {wrongCount, changedPayload, changedTag, changedHeader})
        CHECK(Receive(rx, wire, 100) == RxResult::IntegrityFailure);
    CHECK(Receive(rx, truncated, 100) == RxResult::Invalid);
    CHECK(Receive(rx, Hex("010203"), 100) == RxResult::UnsupportedControl);
    CHECK(rx.state().next == 0);
    CHECK(rx.state().deliver == 0);
    CHECK(rx.state().reorder == 0);
    CHECK(rx.state().bufferedBytes == 0);
    CHECK_FALSE(rx.state().deadline);
    CHECK(deliveries.empty());
    REQUIRE(Receive(rx, correct, 12) == RxResult::Accepted);
    CHECK(deliveries == std::vector<Delivery>{{0, plain}});
    CHECK(Receive(rx, correct, 11) == RxResult::InvalidTime);
    CHECK(Receive(rx, correct, 12) == RxResult::Stale);
    rx.release();
    CHECK(Receive(rx, correct, 13) == RxResult::Released);
    CHECK_FALSE(rx.expire(15));
}

TEST_CASE("nr/pdcp/entity: signalling padding and explicit cipher-only DRB")
{
    const Bytes plain{0x90, 0x01};
    Bytes wire;
    auto capture = [&](const Bytes &pdu) { wire = pdu; return true; };
    Tx signalling(Profile::Srb12, FixtureContext(Profile::Srb12, Direction::Downlink, 1, 1, 0, 0, false, false),
                  capture);
    REQUIRE(signalling.submit(plain.data(), plain.size()) == TxResult::Submitted);
    CHECK(wire == Hex("0000900100000000"));
    wire.front() |= 0xf0; // SRB has no D/C bit.
    Rx padded({Profile::Srb12, 5, 64},
              FixtureContext(Profile::Srb12, Direction::Downlink, 1, 1, 0, 0, false, false),
              [&](uint32_t count, const Bytes &data) { CHECK(count == 0); CHECK(data == plain); });
    REQUIRE(Receive(padded, wire) == RxResult::Accepted);

    Tx cipher(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Uplink, 1, 1, 0, 0, true, false), capture);
    REQUIRE(cipher.submit(plain.data(), plain.size()) == TxResult::Submitted);
    REQUIRE(wire.size() == 4);
    wire[2] ^= 0x80;
    Rx cipherOnly({Profile::Drb12, 5, 64},
                  FixtureContext(Profile::Drb12, Direction::Uplink, 1, 1, 0, 0, true, false),
                  [&](uint32_t, const Bytes &data) { CHECK(data == Bytes{0x10, 0x01}); });
    REQUIRE(Receive(cipherOnly, wire) == RxResult::Accepted);
}

TEST_CASE("nr/pdcp/entity: COUNT is allocated once across rejection, retries and release")
{
    const Bytes plain{0xfe};
    std::vector<Bytes> attempts;
    bool accepting = false;
    const auto submit = [&](const Bytes &wire) { attempts.push_back(wire); return accepting; };
    Tx tx(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Uplink), submit);
    CHECK_FALSE(tx.retry());
    CHECK(tx.submit(nullptr, 1) == TxResult::Invalid);
    CHECK(tx.submit(plain.data(), 0) == TxResult::Invalid);
    CHECK(tx.submit(plain.data(), MaxSduSize + 1) == TxResult::Invalid);
    CHECK(tx.nextCount() == 0);
    CHECK(tx.submit(plain.data(), plain.size()) == TxResult::Pending);
    CHECK(tx.nextCount() == 1);
    CHECK(tx.hasPending());
    CHECK(tx.submit(plain.data(), plain.size()) == TxResult::Busy);
    CHECK_FALSE(tx.retry());
    accepting = true;
    REQUIRE(tx.retry());
    CHECK_FALSE(tx.hasPending());
    REQUIRE(attempts.size() == 3);
    CHECK(attempts[0] == attempts[1]);
    CHECK(attempts[1] == attempts[2]);
    CHECK(tx.nextCount() == 1);

    accepting = false;
    REQUIRE(tx.submit(plain.data(), plain.size()) == TxResult::Pending);
    CHECK(attempts.back() != attempts[0]);
    tx.release();
    tx.release();
    CHECK_FALSE(tx.hasPending());
    CHECK_FALSE(tx.retry());
    CHECK(tx.nextCount() == 2);
    CHECK(tx.submit(plain.data(), plain.size()) == TxResult::Released);

    Tx final(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Downlink), submit);
    StateSeed::Set(final, 0xffffffff);
    REQUIRE(final.submit(plain.data(), plain.size()) == TxResult::Pending);
    CHECK(final.nextCount() == CountLimit);
    accepting = true;
    REQUIRE(final.retry());
    CHECK(final.submit(plain.data(), plain.size()) == TxResult::Exhausted);

    auto context = FixtureContext(Profile::Drb12, Direction::Downlink);
    context.invalidate();
    CHECK_THROWS_AS(Tx(Profile::Drb12, std::move(context), submit), std::invalid_argument);
    CHECK_THROWS_AS(Tx(Profile::Srb12, FixtureContext(Profile::Drb12, Direction::Downlink), submit), std::invalid_argument);
    CHECK_THROWS_AS(Tx(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Downlink), {}), std::invalid_argument);
}

TEST_CASE("nr/pdcp/entity: receive window, HFN transitions and half-window edges")
{
    struct Window { uint32_t deliver, wireCount; RxResult expected; };
    const Window edges[] = {
        {0, 2047, RxResult::Accepted}, {0, 2048, RxResult::CountOutOfRange},
        {2048, 4096, RxResult::IntegrityFailure}, // shift == -2048, HFN remains zero
        {2049, 4096, RxResult::Accepted},        // shift < -2048, HFN becomes one
        {4096, 2048, RxResult::Stale},           // shift == +2048, previous HFN
        {4096, 6143, RxResult::Accepted},       // shift < +2048, current HFN
        {0xffffffff, 0, RxResult::CountOutOfRange}, // no higher HFN at the final SN
    };
    for (const auto &edge : edges)
    {
        CAPTURE(edge.deliver);
        CAPTURE(edge.wireCount);
        Bytes wire;
        const Bytes data{0x56, 0x78};
        Tx tx(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Uplink),
              [&](const Bytes &pdu) { wire = pdu; return true; });
        StateSeed::Set(tx, edge.wireCount);
        REQUIRE(tx.submit(data.data(), data.size()) == TxResult::Submitted);
        Rx rx({Profile::Drb12, 12, 32}, FixtureContext(Profile::Drb12, Direction::Uplink),
              [](uint32_t, const Bytes &) { FAIL("gap should hold delivery"); });
        StateSeed::Set(rx, edge.deliver);
        CHECK(Receive(rx, wire) == edge.expected);
        CHECK(rx.state().deliver == edge.deliver);
        CHECK(rx.state().next == (edge.expected == RxResult::Accepted ? edge.wireCount + 1 : edge.deliver));
    }
}

TEST_CASE("nr/pdcp/entity: bounded reordering, duplicate, expiry restart and missing PDU")
{
    std::vector<Bytes> wires;
    Tx tx(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Downlink),
          [&](const Bytes &pdu) { wires.push_back(pdu); return true; });
    for (uint8_t i = 0; i < 7; ++i)
    {
        const Bytes plain{i, 0x55};
        REQUIRE(tx.submit(plain.data(), plain.size()) == TxResult::Submitted);
    }
    std::vector<Delivery> deliveries;
    const auto collect = [&](uint32_t count, const Bytes &pdu) { deliveries.emplace_back(count, pdu); };
    Rx rx({Profile::Drb12, 5, 4}, FixtureContext(Profile::Drb12, Direction::Downlink), collect);
    REQUIRE(Receive(rx, wires[1], 10) == RxResult::Accepted);
    CHECK(rx.state().reorder == 2);
    CHECK(rx.state().deadline == 15);
    CHECK(Receive(rx, wires[1], 11) == RxResult::Duplicate);
    REQUIRE(Receive(rx, wires[3], 11) == RxResult::Accepted);
    CHECK(rx.state().next == 4);
    CHECK(rx.state().bufferedBytes == 4);
    CHECK(Receive(rx, wires[4], 11) == RxResult::BufferFull);
    CHECK(rx.state().next == 4);
    CHECK(rx.state().deadline == 15);
    CHECK(deliveries.empty());
    CHECK_FALSE(rx.expire(14));
    REQUIRE(rx.expire(15));
    CHECK(deliveries == std::vector<Delivery>{{1, {1, 0x55}}});
    CHECK(rx.state().deliver == 2);
    CHECK(rx.state().reorder == 4);
    CHECK(rx.state().deadline == 20);
    CHECK(rx.state().bufferedBytes == 2);
    CHECK(Receive(rx, wires[0], 15) == RxResult::Stale);
    REQUIRE(Receive(rx, wires[4], 16) == RxResult::Accepted);
    REQUIRE(rx.expire(20));
    CHECK(deliveries == std::vector<Delivery>{{1, {1, 0x55}}, {3, {3, 0x55}}, {4, {4, 0x55}}});
    CHECK(rx.state().deliver == 5);
    CHECK_FALSE(rx.state().deadline);
    REQUIRE(Receive(rx, wires[6], 21) == RxResult::Accepted);
    REQUIRE(Receive(rx, wires[5], 22) == RxResult::Accepted);
    CHECK(deliveries.size() == 5);
    CHECK(deliveries[3] == Delivery{5, {5, 0x55}});
    CHECK(deliveries[4] == Delivery{6, {6, 0x55}});
    CHECK(rx.state().deliver == 7);
    CHECK(rx.state().bufferedBytes == 0);
    CHECK_FALSE(rx.state().deadline);
    CHECK_FALSE(rx.expire(21));

    Rx infinite({Profile::Drb12, std::nullopt, 2}, FixtureContext(Profile::Drb12, Direction::Downlink), collect);
    REQUIRE(Receive(infinite, wires[1]) == RxResult::Accepted);
    CHECK(infinite.state().reordering);
    CHECK(infinite.state().reorder == 2);
    CHECK_FALSE(infinite.state().deadline);
    CHECK_FALSE(infinite.expire(1000));
    infinite.release();
    CHECK(infinite.state().bufferedBytes == 0);
    CHECK_FALSE(infinite.state().reordering);
    CHECK_FALSE(infinite.state().deadline);

    const Tick last = std::numeric_limits<Tick>::max();
    Rx saturated({Profile::Drb12, 5, 2}, FixtureContext(Profile::Drb12, Direction::Downlink), collect);
    REQUIRE(Receive(saturated, wires[1], last - 1) == RxResult::Accepted);
    CHECK(saturated.state().deadline == last);
    CHECK(saturated.expire(last));

    Rx immediate({Profile::Drb12, 0, 2}, FixtureContext(Profile::Drb12, Direction::Downlink), collect);
    REQUIRE(Receive(immediate, wires[1], 1) == RxResult::Accepted);
    CHECK(immediate.state().deadline == 1);
    CHECK(immediate.expire(1));

    CHECK_THROWS_AS(Rx((RxConfig{Profile::Drb12, 1, 0}), FixtureContext(Profile::Drb12, Direction::Downlink), collect),
                    std::invalid_argument);
    CHECK_THROWS_AS(Rx((RxConfig{Profile::Drb12, 1, MaxRxBufferBytes + 1}),
                       FixtureContext(Profile::Drb12, Direction::Downlink), collect), std::invalid_argument);
    CHECK_THROWS_AS(Rx((RxConfig{Profile::Drb12, 1, 1}), FixtureContext(Profile::Drb12, Direction::Downlink), {}),
                    std::invalid_argument);
}

TEST_CASE("nr/pdcp/entity: bounded malformed and tampered input under the active profile")
{
    for (auto profile : {Profile::Srb12, Profile::Drb12, Profile::Drb18})
    {
        Bytes wire;
        const Bytes payload(9000, 0x57);
        Tx tx(profile, FixtureContext(profile, Direction::Downlink),
              [&](const Bytes &pdu) { wire = pdu; return true; });
        REQUIRE(tx.submit(payload.data(), payload.size()) == TxResult::Submitted);
        std::vector<Bytes> received;
        Rx rx({profile, 10, 4096}, FixtureContext(profile, Direction::Downlink),
              [&](uint32_t, const Bytes &bytes) { received.push_back(bytes); });
        for (size_t i = 0; i < 256; ++i)
        {
            Bytes sample;
            if (i % 2 == 0)
                sample.assign(wire.begin(), wire.begin() + i);
            else
            {
                sample = wire;
                sample[HeaderSize(profile) + (i * 31) % payload.size()] ^= 1u << (i % 8);
            }
            CHECK(Receive(rx, sample, i) != RxResult::Accepted);
        }
        CHECK(rx.state().next == 0);
        CHECK_FALSE(rx.state().deadline);
        CHECK(received.empty());
        REQUIRE(Receive(rx, wire) == RxResult::Accepted);
        CHECK(received == std::vector<Bytes>{payload});
    }
}

TEST_CASE("nr/pdcp/release: a released transmit or receive context refuses all further work")
{
    const auto plain = Hex("1098ab760000d5");

    Bytes wire;
    {
        Tx tx(Profile::Drb12, FixtureContext(Profile::Drb12, Direction::Uplink),
              [&](const Bytes &pdu) { wire = pdu; return true; });
        REQUIRE(tx.submit(plain.data(), plain.size()) == TxResult::Submitted);
        tx.release();
        CHECK(tx.submit(plain.data(), plain.size()) == TxResult::Released);
        CHECK_FALSE(tx.hasPending());
    }

    Rx rx({Profile::Drb12, 10, 4096}, FixtureContext(Profile::Drb12, Direction::Uplink),
          [](uint32_t, const Bytes &) {});
    rx.release();
    CHECK(Receive(rx, wire, 1) == RxResult::Released);
    CHECK(rx.state().deliver == 0);
}
