#include "fixture.hpp"

#include <ext/doctest/doctest.h>
#include <numeric>

using namespace nr::security;
using nr::pdcp::testing::Hex;
using nr::pdcp::testing::HexArray;

TEST_CASE("nr/security/kdf: independent initial AS hierarchy")
{
    // Python hashlib HMAC-SHA-256, TS 33.501 A.8/A.9, synthetic K_AMF 00 through 1f.
    RootKey kamf{};
    std::iota(kamf.begin(), kamf.end(), 0);
    const auto kgnb = DeriveGnbKey(kamf, 0xa1b2c3, AccessType::ThreeGpp);
    REQUIRE(kgnb);
    CHECK(*kgnb == HexArray<32>("fb290dff41972f31dcac9f0d54d642387b67b450ae7475575031292a78d5ac81"));
    CHECK(DeriveGnbKey(kamf, 0, AccessType::ThreeGpp) ==
          HexArray<32>("aa46103135a4c5028c5799ff45e072b217ad1d2a25faa1f4ba898105e96ce664"));
    const std::pair<Purpose, const char *> expected[] = {
        {Purpose::RrcEncryption, "7c61fb9dcdb16174b4790c1a8d5e6bd0"},
        {Purpose::RrcIntegrity, "947d7434de498bc788f8d2793953ba4c"},
        {Purpose::UpEncryption, "39ad4f4ab44ff686f6c2cd269ed1929a"},
        {Purpose::UpIntegrity, "1d9467c403603c8c57c6a8491668d3d7"},
    };
    for (const auto &[purpose, hex] : expected)
    {
        auto key = DeriveAlgorithmKey(*kgnb, purpose, Algorithm::Aes);
        REQUIRE(key);
        CHECK(key->purpose == purpose);
        CHECK(key->algorithm == Algorithm::Aes);
        CHECK(key->bytes == HexArray<16>(hex));
    }
    CHECK_FALSE(DeriveGnbKey(kamf, 0, AccessType::NonThreeGpp));
    CHECK_FALSE(DeriveGnbKey(kamf, 0x01000000, AccessType::ThreeGpp));
    CHECK_FALSE(DeriveGnbKey(kamf, 0, static_cast<AccessType>(0)));
    CHECK_FALSE(DeriveAlgorithmKey(*kgnb, static_cast<Purpose>(7), Algorithm::Aes));
    for (uint8_t invalid : {0, 1, 3, 0x82})
        CHECK_FALSE(DeriveAlgorithmKey(*kgnb, Purpose::RrcIntegrity, static_cast<Algorithm>(invalid)));
}

TEST_CASE("nr/security/adapters: published AES CTR prefix and complete byte-aligned CMAC")
{
    // TS 33.401 V18.0.0 C.1.1 first 248 of 253 bits, C.2.2 all 64 bits.
    // TS 33.501 Annex D maps these EEA2/EIA2 inputs to NEA2/NIA2.
    const auto key = HexArray<16>("d3c5d592327fb11c4035c6680af8c6d1");
    const AlgorithmKey enc{Purpose::UpEncryption, Algorithm::Aes, key};
    const AlgorithmKey mac{Purpose::UpIntegrity, Algorithm::Aes, key};
    auto cipher = Context::Create({1, BearerClass::Data, 0x16, Direction::Downlink},
                                  {Algorithm::Aes, Algorithm::Null, true, false}, &enc, nullptr);
    auto integrity = Context::Create({1, BearerClass::Data, 0x1b, Direction::Downlink},
                                     {Algorithm::Null, Algorithm::Aes, false, true}, nullptr, &mac);
    REQUIRE(cipher);
    REQUIRE(integrity);
    const auto plain = Hex("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1");
    auto data = plain;
    REQUIRE(cipher->cipher(0x398a59b4, data.data(), data.size()));
    CHECK(data == Hex("e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e"));
    REQUIRE(cipher->cipher(0x398a59b4, data.data(), data.size()));
    CHECK(data == plain);
    const auto message = Hex("484583d5afe082ae");
    CHECK(integrity->authenticate(0x398a59b4, message.data(), message.size()) == HexArray<4>("b93787e6"));
    CHECK_FALSE(integrity->authenticate(0, nullptr, 1));
    CHECK_FALSE(integrity->authenticate(0, message.data(), 0));
    CHECK_FALSE(integrity->authenticate(0, message.data(), size_t{1} << 31));
    CHECK_FALSE(cipher->cipher(0, nullptr, 1));
    CHECK_FALSE(cipher->cipher(0, data.data(), 0));
    CHECK_FALSE(cipher->cipher(0, data.data(), size_t{1} << 31));
}

TEST_CASE("nr/security/context: explicit per-function selection, bearer identity and invalidation")
{
    const AlgorithmKey enc{Purpose::RrcEncryption, Algorithm::Aes, {}};
    const AlgorithmKey mac{Purpose::RrcIntegrity, Algorithm::Aes, {}};
    const Identity id{11, BearerClass::Signalling, 3, Direction::Uplink};
    const Protection protectedProfile{Algorithm::Aes, Algorithm::Aes, true, true};

    CHECK_FALSE(Context::Create({0, id.bearerClass, 3, id.direction}, {}, nullptr, nullptr));
    CHECK_FALSE(Context::Create({1, id.bearerClass, 0, id.direction}, {}, nullptr, nullptr));
    CHECK_FALSE(Context::Create({1, id.bearerClass, 4, id.direction}, {}, nullptr, nullptr));
    CHECK_FALSE(Context::Create({1, BearerClass::Data, 33, id.direction}, {}, nullptr, nullptr));
    CHECK_FALSE(Context::Create({1, static_cast<BearerClass>(2), 1, id.direction}, {}, nullptr, nullptr));
    CHECK_FALSE(Context::Create({1, id.bearerClass, 1, static_cast<Direction>(2)}, {}, nullptr, nullptr));
    CHECK_FALSE(Context::Create(id, protectedProfile, &mac, &enc));
    CHECK_FALSE(Context::Create(id, protectedProfile, nullptr, &mac));
    CHECK_FALSE(Context::Create(id, protectedProfile, &enc, nullptr));
    CHECK_FALSE(Context::Create(id, {}, &enc, nullptr));
    CHECK_FALSE(Context::Create(id, {Algorithm::Aes, Algorithm::Aes, true, false}, &enc, &mac));
    CHECK_FALSE(Context::Create(id, {Algorithm::Null, Algorithm::Null, true, false}, nullptr, nullptr));
    CHECK_FALSE(Context::Create(id, {Algorithm::Null, Algorithm::Null, false, true}, nullptr, nullptr));
    for (uint8_t invalid : {1, 3, 0xff})
    {
        CHECK_FALSE(Context::Create(id, {static_cast<Algorithm>(invalid), Algorithm::Null, false, false}, nullptr, nullptr));
        CHECK_FALSE(Context::Create(id, {Algorithm::Null, static_cast<Algorithm>(invalid), false, false}, nullptr, nullptr));
    }

    auto inactive = Context::Create(id, {Algorithm::Aes, Algorithm::Aes, false, false}, &enc, &mac);
    auto integrityOnly = Context::Create(id, {Algorithm::Aes, Algorithm::Aes, false, true}, &enc, &mac);
    REQUIRE(inactive);
    REQUIRE(integrityOnly);
    uint8_t data = 0x97;
    CHECK(inactive->cipher(0, &data, 1));
    CHECK(data == 0x97);
    CHECK_FALSE(inactive->authenticate(0, &data, 1));
    auto owned = std::move(*integrityOnly);
    CHECK_FALSE(integrityOnly->valid());
    CHECK(owned.identity().generation == 11);
    CHECK(owned.protection().integrityActive);
    CHECK_FALSE(owned.protection().cipherActive);
    REQUIRE(owned.authenticate(0, &data, 1));
    owned.invalidate();
    owned.invalidate();
    CHECK_FALSE(owned.valid());
    CHECK_FALSE(owned.cipher(0, &data, 1));
    CHECK_FALSE(owned.authenticate(0, &data, 1));
}
