#include <ext/doctest/doctest.h>

#include <unordered_map>

#include <nr/gnb/ngap/task.hpp>
#include <test/support/nts_driver.hpp>
#include <utils/logger.hpp>

namespace nr::gnb
{

// Narrow test-only probe: grants the test access to the private context registry and lookup helpers so identity
// ownership and idempotent deletion can be verified deterministically without building ASN.1 PDUs. It exposes no
// production API and never bypasses the resolver that the message path uses.
struct NgapContextProbe
{
    static void addUe(NgapTask &task, int ctxId, int64_t ran, int64_t amf, int assoc, uint64_t epoch = 1)
    {
        auto *ue = new NgapUeContext(ctxId);
        ue->ranUeNgapId = ran;
        ue->amfUeNgapId = amf;
        ue->associatedAmfId = assoc;
        ue->radioEpoch = epoch;
        task.m_ueCtx[ctxId] = ue;
    }
    static void addAmf(NgapTask &task, int amfId) { task.m_amfCtx[amfId] = new NgapAmfContext(); }
    static size_t ueCount(NgapTask &task) { return task.m_ueCtx.size(); }
    static size_t amfCount(NgapTask &task) { return task.m_amfCtx.size(); }
    static NgapUeContext *pair(NgapTask &task, int amf, const NgapIdPair &id) { return task.findUeByNgapIdPair(amf, id); }
    static NgapUeContext *byAmf(NgapTask &task, int amf, int64_t id) { return task.findUeByAmfId(amf, id); }
    static NgapUeContext *byId(NgapTask &task, int id) { return task.findUeContext(id); }
    static void delUe(NgapTask &task, int id) { task.deleteUeContext(id); }
    static void delAmf(NgapTask &task, int id) { task.deleteAmfContext(id); }
};

} // namespace nr::gnb

namespace
{
using namespace nr::gnb;

NgapIdPair ranOnly(int64_t ran) { return NgapIdPair{std::nullopt, ran}; }
NgapIdPair amfOnly(int64_t amf) { return NgapIdPair{amf, std::nullopt}; }
NgapIdPair both(int64_t amf, int64_t ran) { return NgapIdPair{amf, ran}; }
} // namespace

TEST_CASE("nr/gnb/ngap: AMF association scopes RAN and AMF UE NGAP identity")
{
    // UE 1 lives on AMF association 100 (RAN 10, AMF 20); UE 2 on association 200 (RAN 30, AMF 40).
    NgapUeContext ue1(1);
    ue1.ranUeNgapId = 10;
    ue1.amfUeNgapId = 20;
    ue1.associatedAmfId = 100;
    NgapUeContext ue2(2);
    ue2.ranUeNgapId = 30;
    ue2.amfUeNgapId = 40;
    ue2.associatedAmfId = 200;
    std::unordered_map<int, NgapUeContext *> ctx{{1, &ue1}, {2, &ue2}};

    // (1) correct AMF + correct RAN id (RAN-only message)
    CHECK(resolveUe(100, ranOnly(10), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, ranOnly(10), ctx).ue == &ue1);
    // (2) correct AMF + correct AMF id (AMF-only message)
    CHECK(resolveUe(100, amfOnly(20), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, amfOnly(20), ctx).ue == &ue1);
    // (3) correct AMF + matching pair
    CHECK(resolveUe(100, both(20, 10), ctx).status == UeLookupStatus::Found);
    // (4) wrong AMF with a correct RAN id
    CHECK(resolveUe(200, ranOnly(10), ctx).status == UeLookupStatus::WrongAssociation);
    // (5) wrong AMF with a correct AMF UE NGAP id (scoped: not visible to the other association)
    CHECK(resolveUe(200, amfOnly(20), ctx).status == UeLookupStatus::UnknownAmfId);
    // (6) wrong AMF with an otherwise matching pair
    CHECK(resolveUe(200, both(20, 10), ctx).status == UeLookupStatus::WrongAssociation);
    // (7) correct AMF with a mismatched pair (RAN matches, AMF id does not)
    CHECK(resolveUe(100, both(99, 10), ctx).status == UeLookupStatus::AmfIdMismatch);
    // (8) unknown RAN id
    CHECK(resolveUe(100, ranOnly(999), ctx).status == UeLookupStatus::UnknownRanId);
    // (9) unknown AMF id
    CHECK(resolveUe(100, amfOnly(999), ctx).status == UeLookupStatus::UnknownAmfId);
    // (10) empty pair
    CHECK(resolveUe(100, NgapIdPair{}, ctx).status == UeLookupStatus::EmptyIdPair);
    // rejected resolutions never hand back a context (no mutation, no cross-UE operation)
    CHECK(resolveUe(200, ranOnly(10), ctx).ue == nullptr);
    CHECK(resolveUe(200, amfOnly(20), ctx).ue == nullptr);
}

TEST_CASE("nr/gnb/ngap: the same numeric AMF UE NGAP ID is isolated per association")
{
    NgapUeContext a(1);
    a.ranUeNgapId = 10;
    a.amfUeNgapId = 7; // same numeric AMF UE NGAP ID in both associations
    a.associatedAmfId = 100;
    NgapUeContext b(2);
    b.ranUeNgapId = 30;
    b.amfUeNgapId = 7;
    b.associatedAmfId = 200;
    std::unordered_map<int, NgapUeContext *> ctx{{1, &a}, {2, &b}};

    CHECK(resolveUe(100, amfOnly(7), ctx).ue == &a);
    CHECK(resolveUe(200, amfOnly(7), ctx).ue == &b);
    // A third association must not see either UE.
    CHECK(resolveUe(300, amfOnly(7), ctx).status == UeLookupStatus::UnknownAmfId);
}

TEST_CASE("nr/gnb/ngap: AMF UE NGAP ID zero is a valid identifier, -1 is unassigned")
{
    NgapUeContext zeroId(1);
    zeroId.ranUeNgapId = 10;
    zeroId.amfUeNgapId = 0; // valid zero identifier, distinct from the -1 sentinel
    zeroId.associatedAmfId = 100;
    std::unordered_map<int, NgapUeContext *> ctx{{1, &zeroId}};

    CHECK(resolveUe(100, amfOnly(0), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, amfOnly(0), ctx).ue == &zeroId);
    CHECK(resolveUe(100, both(0, 10), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, amfOnly(-1), ctx).status == UeLookupStatus::UnknownAmfId);
}

TEST_CASE("nr/gnb/ngap: first assignment binds the AMF UE NGAP ID under the matching association")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addUe(ngap, 1, 10, -1, 100); // RAN 10, unassigned AMF id, owned by association 100

    auto *ue = NgapContextProbe::pair(ngap, 100, both(55, 10));
    REQUIRE(ue != nullptr);
    CHECK(ue->amfUeNgapId == 55); // bound exactly once, under the matching association

    NtsTaskDriver::quit(ngap);
}

TEST_CASE("nr/gnb/ngap: scoped AMF lookup accepts zero and rejects a different association")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addUe(ngap, 1, 10, 0, 100);
    NgapContextProbe::addUe(ngap, 2, 30, 0, 200);

    CHECK(NgapContextProbe::byAmf(ngap, 100, 0) != nullptr);
    CHECK(NgapContextProbe::byAmf(ngap, 200, 0) != nullptr);
    CHECK(NgapContextProbe::byAmf(ngap, 100, 0) != NgapContextProbe::byAmf(ngap, 200, 0));
    CHECK(NgapContextProbe::byAmf(ngap, 300, 0) == nullptr);
    CHECK(NgapContextProbe::byAmf(ngap, 100, -1) == nullptr);

    NtsTaskDriver::quit(ngap);
}

TEST_CASE("nr/gnb/ngap: deleting a UE context is idempotent and never poisons the registry")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addUe(ngap, 1, 10, 0, 100);
    REQUIRE(NgapContextProbe::ueCount(ngap) == 1);

    NgapContextProbe::delUe(ngap, 1);
    CHECK(NgapContextProbe::ueCount(ngap) == 0);
    CHECK(NgapContextProbe::byId(ngap, 1) == nullptr);

    // Deleting an unknown / already-deleted id must not insert a null entry.
    NgapContextProbe::delUe(ngap, 1);
    NgapContextProbe::delUe(ngap, 424242);
    CHECK(NgapContextProbe::ueCount(ngap) == 0);

    // The same internal UE ID can be recreated cleanly after deletion.
    NgapContextProbe::addUe(ngap, 1, 11, 0, 100);
    CHECK(NgapContextProbe::ueCount(ngap) == 1);
    CHECK(NgapContextProbe::byId(ngap, 1) != nullptr);

    NtsTaskDriver::quit(ngap);
}

TEST_CASE("nr/gnb/ngap: deleting an AMF context is idempotent")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addAmf(ngap, 100);
    REQUIRE(NgapContextProbe::amfCount(ngap) == 1);

    NgapContextProbe::delAmf(ngap, 100);
    CHECK(NgapContextProbe::amfCount(ngap) == 0);
    NgapContextProbe::delAmf(ngap, 100);   // repeated deletion is safe
    NgapContextProbe::delAmf(ngap, 999);   // unknown deletion does not insert
    CHECK(NgapContextProbe::amfCount(ngap) == 0);

    NtsTaskDriver::quit(ngap);
}
