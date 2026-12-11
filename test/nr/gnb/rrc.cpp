#include <ext/doctest/doctest.h>
#include <unistd.h>

#include <asn/ngap/ASN_NGAP_FiveG-S-TMSI.h>
#include <asn/rrc/ASN_RRC_PCCH-Message.h>
#include <asn/rrc/ASN_RRC_Paging.h>
#include <asn/rrc/ASN_RRC_PagingRecord.h>
#include <asn/rrc/ASN_RRC_PagingRecordList.h>
#include <lib/rrc/encode.hpp>
#include <nr/gnb/rls/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <test/support/nts_driver.hpp>

TEST_CASE("nr/gnb/rrc: Paging preserves the full NGAP temporary identity")
{
    using namespace nr::gnb;
    GnbConfig config{};
    const auto pid = static_cast<unsigned>(getpid());
    config.linkIp = "127.77." + std::to_string((pid >> 8) & 255) + "." + std::to_string(pid & 255);
    LogBase log{""};
    TaskBase base{&config, &log};
    GnbRlsTask radio{&base};
    GnbRrcTask rrc{&base};
    base.rlsTask = &radio;

    auto event = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::PAGING);
    event->uePagingTmsi = asn::WrapUnique(asn::New<ASN_NGAP_FiveG_S_TMSI>(), asn_DEF_ASN_NGAP_FiveG_S_TMSI);
    asn::SetBitStringInt<10>(0x143, event->uePagingTmsi->aMFSetID);
    asn::SetBitStringInt<6>(0x2b, event->uePagingTmsi->aMFPointer);
    asn::SetOctetString4(event->uePagingTmsi->fiveG_TMSI, octet4{0x11223344});
    rrc.push(std::move(event));
    REQUIRE(NtsTaskDriver::runOnce(rrc));

    auto sent = NtsTaskDriver::take(radio);
    REQUIRE(sent);
    const auto &delivery = dynamic_cast<const NmGnbRrcToRls &>(*sent);
    CHECK(delivery.ueId == 0);
    CHECK(delivery.channel == rrc::RrcChannel::PCCH);
    auto decoded = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_PCCH_Message>(asn_DEF_ASN_RRC_PCCH_Message, delivery.pdu),
                                   asn_DEF_ASN_RRC_PCCH_Message);
    REQUIRE(decoded);
    REQUIRE(decoded->message.present == ASN_RRC_PCCH_MessageType_PR_c1);
    REQUIRE(decoded->message.choice.c1->present == ASN_RRC_PCCH_MessageType__c1_PR_paging);
    const auto &list = decoded->message.choice.c1->choice.paging->pagingRecordList->list;
    REQUIRE(list.count == 1);
    const auto &identity = list.array[0]->ue_Identity;
    CHECK(identity.present == ASN_RRC_PagingUE_Identity_PR_ng_5G_S_TMSI);
    CHECK(asn::GetOctetString(identity.choice.ng_5G_S_TMSI).toHexString() == "50EB11223344");
    NtsTaskDriver::quit(radio);
    NtsTaskDriver::quit(rrc);
}
