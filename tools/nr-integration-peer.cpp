#include "nr-fixture-user-plane.hpp"
#include "nr-fixture-rrc.hpp"

#include <asn/rrc/ASN_RRC_DL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_RRCReject.h>
#include <asn/rrc/ASN_RRC_RRCReject-IEs.h>

#include <asn/ngap/ASN_NGAP_UEContextModificationRequest.h>
#include <asn/ngap/ASN_NGAP_UEContextModificationResponse.h>
#include <asn/ngap/ASN_NGAP_AllowedNSSAI-Item.h>
#include <asn/ngap/ASN_NGAP_AssociatedQosFlowItem.h>
#include <asn/ngap/ASN_NGAP_GTPTunnel.h>
#include <asn/ngap/ASN_NGAP_FiveG-S-TMSI.h>
#include <asn/ngap/ASN_NGAP_TAIListForPagingItem.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSUReq.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestItem.h>
#include <asn/ngap/ASN_NGAP_NonDynamic5QIDescriptor.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleasedItemRelRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceToReleaseItemRelCmd.h>
#include <asn/ngap/ASN_NGAP_PLMNSupportItem.h>
#include <asn/ngap/ASN_NGAP_ServedGUAMIItem.h>
#include <asn/ngap/ASN_NGAP_SecurityResult.h>
#include <asn/ngap/ASN_NGAP_SliceSupportItem.h>
#include <asn/ngap/ASN_NGAP_UE-NGAP-ID-pair.h>
#include <asn/ngap/ASN_NGAP_NGReset.h>
#include <asn/ngap/ASN_NGAP_NGResetAcknowledge.h>
#include <asn/ngap/ASN_NGAP_ResetType.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionList.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionItem.h>
#include <asn/ngap/ASN_NGAP_AMF-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_RAN-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_UEContextReleaseRequest.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyRequest.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyResponse.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyUnsuccessfulTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyItemModReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyItemModRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToModifyItemModRes.h>
#include <asn/ngap/ASN_NGAP_QosFlowAddOrModifyRequestItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowAddOrModifyResponseItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowAddOrModifyResponseList.h>
#include <asn/ngap/ASN_NGAP_QosFlowWithCauseItem.h>

#include <lib/crypt/crypt.hpp>
#include <lib/crypt/milenage.hpp>
#include <asn/ngap/ASN_NGAP_UnsuccessfulOutcome.h>
#include <asn/ngap/ASN_NGAP_InitialContextSetupFailure.h>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <nr/ue/nas/enc.hpp>
#include <nr/ue/nas/keys.hpp>
#include <platform/qos/rate.hpp>

namespace nr_fixture
{
constexpr uint32_t ulTeid(int psi) { return 0x12340000u + psi; }
int sessionQfi(int psi, bool full)
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    const bool dualStackFixture = scenario && (std::strcmp(scenario, "ipv6") == 0 ||
                                               std::strcmp(scenario, "ipv4v6") == 0);
    // The plain dual-stack cases exercise independent sessions sharing a QFI number.
    return full && psi == 2 && !dualStackFixture ? 17 : 9;
}

bool rateFixture()
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    return scenario && std::strncmp(scenario, "qos-rate-", 9) == 0;
}

bool ipFixture()
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    return scenario && (std::strcmp(scenario, "ipv6") == 0 || std::strcmp(scenario, "ipv4v6") == 0 || std::strncmp(scenario, "qos-", 4) == 0);
}

static bool standaloneUeRateFixture()
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    return scenario && std::strcmp(scenario, "qos-rate-ipv4") == 0;
}

static bool sameRateFixture()
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    return scenario && (std::strcmp(scenario, "qos-rate-qfi-128") == 0 ||
                        std::strcmp(scenario, "qos-rate-dual-128") == 0 ||
                        std::strcmp(scenario, "qos-rate-dual-rebuild") == 0);
}

static bool rebuildFixture()
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    return scenario && std::strcmp(scenario, "qos-rate-dual-rebuild") == 0;
}

static qos::RatePair fixtureUeRate()
{
    const auto *scenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
    if (scenario && std::strcmp(scenario, "qos-rate-qfi-128") == 0)
        return qos::RatePair{1000000000, 1000000000};
    if (scenario && (std::strcmp(scenario, "qos-rate-dual-128") == 0 ||
                     std::strcmp(scenario, "qos-rate-dual-rebuild") == 0))
        return qos::RatePair{64000, 64000};
    return rateFixture() ? qos::RatePair{192000, 192000} :
           ipFixture() ? qos::RatePair{65536, 65536} : qos::RatePair{4096, 960};
}

static qos::RatePair fixtureSessionRate(int psi)
{
    if (sameRateFixture())
        return qos::RatePair{128000, 128000};
    if (rateFixture())
        return psi == 1 ? qos::RatePair{64000, 64000} : qos::RatePair{256000, 256000};
    return ipFixture() ? qos::RatePair{65536, 65536} : qos::RatePair{1024, 4096};
}

void N2::initialContext(const OctetString &securityKey, const OctetString &nas, const std::string &scenario) const
{
    auto pdu = makePdu<ASN_NGAP_InitialContextSetupRequest>();
    addIds(*pdu);
    if (!standaloneUeRateFixture())
        addIe<ASN_NGAP_UEAggregateMaximumBitRate_t>(*pdu, asn_DEF_ASN_NGAP_UEAggregateMaximumBitRate,
            ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate, ASN_NGAP_Criticality_reject, [](auto &value) {
                const auto rates = fixtureUeRate();
                asn::SetUnsigned64(rates.downlink, value.uEAggregateMaximumBitRateDL);
                asn::SetUnsigned64(rates.uplink, value.uEAggregateMaximumBitRateUL);
            });
    addIe<ASN_NGAP_GUAMI_t>(*pdu, asn_DEF_ASN_NGAP_GUAMI, ASN_NGAP_ProtocolIE_ID_id_GUAMI,
        ASN_NGAP_Criticality_reject, [](auto &v) {
            asn::SetOctetString3(v.pLMNIdentity, octet3{0x99f907});
            asn::SetBitStringInt<8>(1, v.aMFRegionID);
            asn::SetBitStringInt<10>(1, v.aMFSetID);
            asn::SetBitStringInt<6>(1, v.aMFPointer);
        });
    addIe<ASN_NGAP_AllowedNSSAI_t>(*pdu, asn_DEF_ASN_NGAP_AllowedNSSAI, ASN_NGAP_ProtocolIE_ID_id_AllowedNSSAI,
        ASN_NGAP_Criticality_reject, [](auto &v) {
            auto *item = asn::New<ASN_NGAP_AllowedNSSAI_Item>();
            asn::SetOctetString1(item->s_NSSAI.sST, 1);
            asn::SequenceAdd(v, item);
        });
    addIe<ASN_NGAP_UESecurityCapabilities_t>(*pdu, asn_DEF_ASN_NGAP_UESecurityCapabilities,
        ASN_NGAP_ProtocolIE_ID_id_UESecurityCapabilities, ASN_NGAP_Criticality_reject, [&](auto &v) {
            asn::SetBitStringInt<16>(scenario == "capability" ? 0x8000 : 0x4000, v.nRencryptionAlgorithms);
            asn::SetBitStringInt<16>(0x4000, v.nRintegrityProtectionAlgorithms);
            asn::SetBitStringInt<16>(0, v.eUTRAencryptionAlgorithms);
            asn::SetBitStringInt<16>(0, v.eUTRAintegrityProtectionAlgorithms);
        });
    if (scenario != "missing-key")
        addIe<ASN_NGAP_SecurityKey_t>(*pdu, asn_DEF_ASN_NGAP_SecurityKey, ASN_NGAP_ProtocolIE_ID_id_SecurityKey,
            ASN_NGAP_Criticality_reject, [&](auto &v) { asn::SetBitString(v, securityKey); });
    if (nas.length())
        addNas(*pdu, nas);
    send(pdu, ueStream);
    if (scenario.empty() || (scenario == "success" || scenario == "full") || scenario == "protected-mac")
    {
        auto response = outcome(14);
        checkIds(response->choice.successfulOutcome->value.choice.InitialContextSetupResponse);
        return;
    }
    uint16_t stream{};
    auto response = receive(0x40, 14, stream);
    auto &failure = response->choice.unsuccessfulOutcome->value.choice.InitialContextSetupFailure;
    checkIds(failure);
    const auto *cause = asn::ngap::GetProtocolIe(&failure, ASN_NGAP_ProtocolIE_ID_id_Cause);
    require(stream == ueStream && cause && cause->Cause.present == ASN_NGAP_Cause_PR_radioNetwork,
            "Initial Context Setup did not produce a UE-associated radio-network failure");
    std::cout << "NR-INITIAL-CONTEXT-SECURITY-FAILURE scenario=" << scenario << std::endl;
}

static OctetString setupTransfer(int psi, bool full, bool requireProtection, int ipType, uint32_t ulTeidValue = 0)
{
    ASN_NGAP_PDUSessionResourceSetupRequestTransfer_t transfer{};
    auto *ambr = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    ambr->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate;
    ambr->criticality = ASN_NGAP_Criticality_reject;
    ambr->value.present =
        ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_PDUSessionAggregateMaximumBitRate;
    auto &rate = ambr->value.choice.PDUSessionAggregateMaximumBitRate;
    const auto rates = fixtureSessionRate(psi);
    asn::SetUnsigned64(rates.downlink, rate.pDUSessionAggregateMaximumBitRateDL);
    asn::SetUnsigned64(rates.uplink, rate.pDUSessionAggregateMaximumBitRateUL);
    asn::ngap::AddProtocolIe(transfer, ambr);

    auto *tunnel = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    tunnel->id = ASN_NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation;
    tunnel->criticality = ASN_NGAP_Criticality_reject;
    tunnel->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_UPTransportLayerInformation;
    auto &transport = tunnel->value.choice.UPTransportLayerInformation;
    transport.present = ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    transport.choice.gTPTunnel = asn::New<ASN_NGAP_GTPTunnel>();
    asn::SetBitString(transport.choice.gTPTunnel->transportLayerAddress, OctetString::FromHex("7f000003"));
    asn::SetOctetString4(transport.choice.gTPTunnel->gTP_TEID, octet4{ulTeidValue ? ulTeidValue : ulTeid(psi)});
    asn::ngap::AddProtocolIe(transfer, tunnel);

    auto *type = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    type->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionType;
    type->criticality = ASN_NGAP_Criticality_reject;
    type->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_PDUSessionType;
    type->value.choice.PDUSessionType = ipType == 1 ? ASN_NGAP_PDUSessionType_ipv4 :
        ipType == 2 ? ASN_NGAP_PDUSessionType_ipv6 : ASN_NGAP_PDUSessionType_ipv4v6;
    asn::ngap::AddProtocolIe(transfer, type);

    if (full)
    {
        auto *security = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
        security->id = ASN_NGAP_ProtocolIE_ID_id_SecurityIndication;
        security->criticality = ASN_NGAP_Criticality_reject;
        security->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_SecurityIndication;
        auto &policy = security->value.choice.SecurityIndication;
        policy.integrityProtectionIndication = requireProtection ? ASN_NGAP_IntegrityProtectionIndication_required
                                                               : ASN_NGAP_IntegrityProtectionIndication_not_needed;
        policy.confidentialityProtectionIndication = ASN_NGAP_ConfidentialityProtectionIndication_required;
        asn::ngap::AddProtocolIe(transfer, security);
    }

    auto *flows = asn::New<ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs>();
    flows->id = ASN_NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList;
    flows->criticality = ASN_NGAP_Criticality_reject;
    flows->value.present = ASN_NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_QosFlowSetupRequestList;
    auto *flow = asn::New<ASN_NGAP_QosFlowSetupRequestItem>();
    flow->qosFlowIdentifier = sessionQfi(psi, full);
    auto &params = flow->qosFlowLevelQosParameters;
    params.qosCharacteristics.present = ASN_NGAP_QosCharacteristics_PR_nonDynamic5QI;
    params.qosCharacteristics.choice.nonDynamic5QI = asn::New<ASN_NGAP_NonDynamic5QIDescriptor>();
    params.qosCharacteristics.choice.nonDynamic5QI->fiveQI = 9;
    params.allocationAndRetentionPriority.priorityLevelARP = 8;
    asn::SequenceAdd(flows->value.choice.QosFlowSetupRequestList, flow);
    asn::ngap::AddProtocolIe(transfer, flows);

    auto result = codec::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, &transfer);
    ASN_STRUCT_RESET(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, &transfer);
    require(result.length() > 0, "unable to encode setup transfer");
    return result;
}

uint32_t N2::sessionSetup(int psi, const OctetString &nas, bool reject, bool full, bool requireProtection,
                          bool releaseWhilePending, int ipType, bool deferResponse, uint32_t ulTeidValue) const
{
    auto pdu = makePdu<ASN_NGAP_PDUSessionResourceSetupRequest>();
    addIds(*pdu);
    if (standaloneUeRateFixture() && psi == 1)
        addIe<ASN_NGAP_UEAggregateMaximumBitRate_t>(*pdu, asn_DEF_ASN_NGAP_UEAggregateMaximumBitRate,
            ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate, ASN_NGAP_Criticality_ignore, [](auto &value) {
                const auto rates = fixtureUeRate();
                asn::SetUnsigned64(rates.downlink, value.uEAggregateMaximumBitRateDL);
                asn::SetUnsigned64(rates.uplink, value.uEAggregateMaximumBitRateUL);
            });
    addIe<ASN_NGAP_PDUSessionResourceSetupListSUReq_t>(*pdu, asn_DEF_ASN_NGAP_PDUSessionResourceSetupListSUReq,
        ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSUReq, ASN_NGAP_Criticality_reject, [&](auto &list) {
            auto *item = asn::New<ASN_NGAP_PDUSessionResourceSetupItemSUReq>();
            item->pDUSessionID = psi;
            asn::SetOctetString1(item->s_NSSAI.sST, 1);
            if (nas.length())
            {
                item->pDUSessionNAS_PDU = asn::New<ASN_NGAP_NAS_PDU_t>();
                asn::SetOctetString(*item->pDUSessionNAS_PDU, nas);
            }
            asn::SetOctetString(item->pDUSessionResourceSetupRequestTransfer,
                                setupTransfer(psi, full, requireProtection, ipType, ulTeidValue));
            asn::SequenceAdd(list, item);
        });
    send(pdu, ueStream);
    if (deferResponse)
        // Request is on the wire but its terminal Response is deliberately not awaited here: the release path owns
        // the pending window, and any later Setup Response is audited by awaitUniqueReleaseComplete().
        return 0;
    if (releaseWhilePending)
    {
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!std::filesystem::exists("rrc-config-pending"))
        {
            require(std::chrono::steady_clock::now() < deadline, "relay did not observe pending DRB configuration");
            std::this_thread::sleep_for(5ms);
        }
        sendSessionRelease(psi);
    }
    auto response = outcome(29);
    auto &msg = response->choice.successfulOutcome->value.choice.PDUSessionResourceSetupResponse;
    checkIds(msg);
    auto *success = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSURes);
    auto *failure = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListSURes);
    if (reject)
    {
        require(!success && failure && failure->PDUSessionResourceFailedToSetupListSURes.list.count == 1,
                "invalid NGAP setup was not refused");
        // WP-C: validate the actual decoded failed-to-setup item, not merely "one failure exists" — its PSI must equal
        // the requested target PSI.
        const auto *failedItem = failure->PDUSessionResourceFailedToSetupListSURes.list.array[0];
        require(failedItem != nullptr && failedItem->pDUSessionID == psi,
                "failed-to-setup item PSI does not equal the requested target PSI");
        m_lastFailedPsi = static_cast<int>(failedItem->pDUSessionID);
        return 0;
    }
    require(!failure && success && success->PDUSessionResourceSetupListSURes.list.count == 1,
            "NGAP setup did not accept one session");
    const auto *item = success->PDUSessionResourceSetupListSURes.list.array[0];
    require(item->pDUSessionID == psi, "NGAP setup response PSI mismatch");
    auto transfer = asn::WrapUnique(codec::Decode<ASN_NGAP_PDUSessionResourceSetupResponseTransfer>(
        asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer, item->pDUSessionResourceSetupResponseTransfer),
        asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer);
    require(transfer != nullptr, "setup response transfer decode failed");
    const auto &info = transfer->dLQosFlowPerTNLInformation;
    const auto &tunnel = info.uPTransportLayerInformation;
    require(tunnel.present == ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel &&
                asn::GetOctetString(tunnel.choice.gTPTunnel->transportLayerAddress) == OctetString::FromHex("7f000002") &&
                info.associatedQosFlowList.list.count == 1 &&
                info.associatedQosFlowList.list.array[0]->qosFlowIdentifier == sessionQfi(psi, full),
            "NGAP setup response DL address or QFI mismatch");
    if (full)
        require(transfer->securityResult &&
                    transfer->securityResult->integrityProtectionResult == ASN_NGAP_IntegrityProtectionResult_performed &&
                    transfer->securityResult->confidentialityProtectionResult == ASN_NGAP_ConfidentialityProtectionResult_performed,
                "protected setup did not report both security results");
    auto teid = static_cast<uint32_t>(asn::GetOctet4(tunnel.choice.gTPTunnel->gTP_TEID));
    require(teid != 0, "NGAP returned zero DL TEID");
    recordSession(amfUeId, psi, sessionQfi(psi, full), ulTeidValue ? ulTeidValue : ulTeid(psi), teid);
    return teid;
}

void N2::sendSessionRelease(int psi, const OctetString &nas) const
{
    auto pdu = makePdu<ASN_NGAP_PDUSessionResourceReleaseCommand>();
    addIds(*pdu);
    if (nas.length())
        addNas(*pdu, nas);
    addIe<ASN_NGAP_PDUSessionResourceToReleaseListRelCmd_t>(*pdu, asn_DEF_ASN_NGAP_PDUSessionResourceToReleaseListRelCmd,
        ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceToReleaseListRelCmd, ASN_NGAP_Criticality_reject, [&](auto &list) {
            auto *item = asn::New<ASN_NGAP_PDUSessionResourceToReleaseItemRelCmd>();
            item->pDUSessionID = psi;
            ASN_NGAP_PDUSessionResourceReleaseCommandTransfer_t transfer{};
            transfer.cause.present = ASN_NGAP_Cause_PR_nas;
            transfer.cause.choice.nas = ASN_NGAP_CauseNas_normal_release;
            auto data = codec::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceReleaseCommandTransfer, &transfer);
            require(data.length() > 0, "unable to encode release transfer");
            asn::SetOctetString(item->pDUSessionResourceReleaseCommandTransfer, data);
            asn::SequenceAdd(list, item);
        });
    send(pdu, ueStream);
}

void N2::receiveSessionRelease(int psi) const
{
    auto pdu = outcome(28);
    auto &msg = pdu->choice.successfulOutcome->value.choice.PDUSessionResourceReleaseResponse;
    checkIds(msg);
    const auto *list = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceReleasedListRelRes);
    require(list && list->PDUSessionResourceReleasedListRelRes.list.count == 1 &&
                list->PDUSessionResourceReleasedListRelRes.list.array[0]->pDUSessionID == psi,
            "NGAP session release response PSI mismatch");
}

void N2::sendSessionModify(int psi, int qfi, bool release, int fiveQi, const OctetString &nas, bool duplicate, uint64_t rate) const
{
    ASN_NGAP_PDUSessionResourceModifyRequestTransfer_t transfer{};
    auto *ie = asn::New<ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs>();
    ie->criticality = ASN_NGAP_Criticality_reject;
    if (rate)
    {
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate;
        ie->value.present = ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs__value_PR_PDUSessionAggregateMaximumBitRate;
        auto &ambr = ie->value.choice.PDUSessionAggregateMaximumBitRate;
        asn::SetUnsigned64(rate, ambr.pDUSessionAggregateMaximumBitRateUL);
        asn::SetUnsigned64(rate, ambr.pDUSessionAggregateMaximumBitRateDL);
    }
    else if (release)
    {
        ie->id = ASN_NGAP_ProtocolIE_ID_id_QosFlowToReleaseList;
        ie->value.present = ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs__value_PR_QosFlowListWithCause;
        auto *flow = asn::New<ASN_NGAP_QosFlowWithCauseItem>();
        flow->qosFlowIdentifier = qfi;
        flow->cause.present = ASN_NGAP_Cause_PR_radioNetwork;
        flow->cause.choice.radioNetwork = ASN_NGAP_CauseRadioNetwork_release_due_to_5gc_generated_reason;
        asn::SequenceAdd(ie->value.choice.QosFlowListWithCause, flow);
    }
    else
    {
        ie->id = ASN_NGAP_ProtocolIE_ID_id_QosFlowAddOrModifyRequestList;
        ie->value.present = ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs__value_PR_QosFlowAddOrModifyRequestList;
        auto &list = ie->value.choice.QosFlowAddOrModifyRequestList;
        for (int i = 0; i < (duplicate ? 2 : 1); ++i)
        {
            auto *flow = asn::New<ASN_NGAP_QosFlowAddOrModifyRequestItem>();
            flow->qosFlowIdentifier = qfi;
            flow->qosFlowLevelQosParameters = asn::NewFor(flow->qosFlowLevelQosParameters);
            auto &qos = *flow->qosFlowLevelQosParameters;
            qos.qosCharacteristics.present = ASN_NGAP_QosCharacteristics_PR_nonDynamic5QI;
            auto &five = qos.qosCharacteristics.choice.nonDynamic5QI;
            five = asn::NewFor(five);
            five->fiveQI = fiveQi;
            qos.allocationAndRetentionPriority.priorityLevelARP = 8;
            asn::SequenceAdd(list, flow);
        }
    }
    asn::ngap::AddProtocolIe(transfer, ie);
    if (rate && duplicate)
    {
        auto *second = asn::New<ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs>();
        asn::DeepCopy(asn_DEF_ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs, *ie, second);
        asn::ngap::AddProtocolIe(transfer, second);
    }
    const auto bytes = codec::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceModifyRequestTransfer, &transfer);
    ASN_STRUCT_RESET(asn_DEF_ASN_NGAP_PDUSessionResourceModifyRequestTransfer, &transfer);
    require(bytes.length() > 0, "modify transfer encoding failed");

    auto pdu = makePdu<ASN_NGAP_PDUSessionResourceModifyRequest>();
    addIds(*pdu);
    addIe<ASN_NGAP_PDUSessionResourceModifyListModReq_t>(*pdu, asn_DEF_ASN_NGAP_PDUSessionResourceModifyListModReq,
        ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceModifyListModReq, ASN_NGAP_Criticality_reject, [&](auto &list) {
            auto *item = asn::New<ASN_NGAP_PDUSessionResourceModifyItemModReq>();
            item->pDUSessionID = psi;
            if (nas.length())
            {
                item->nAS_PDU = asn::NewFor(item->nAS_PDU);
                asn::SetOctetString(*item->nAS_PDU, nas);
            }
            asn::SetOctetString(item->pDUSessionResourceModifyRequestTransfer, bytes);
            asn::SequenceAdd(list, item);
        });
    modifying = true;
    send(pdu, ueStream);
}

void N2::receiveSessionModify(int psi, int qfi, bool failure) const
{
    auto response = outcome(26);
    modifying = false;
    auto &msg = response->choice.successfulOutcome->value.choice.PDUSessionResourceModifyResponse;
    checkIds(msg);
    const auto *success = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceModifyListModRes);
    const auto *failed = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToModifyListModRes);
    if (failure)
    {
        require(!success && failed && failed->PDUSessionResourceFailedToModifyListModRes.list.count == 1 &&
                failed->PDUSessionResourceFailedToModifyListModRes.list.array[0]->pDUSessionID == psi,
                "NGAP refused modification without the expected per-PSI failure");
        return;
    }
    require(!failed && success && success->PDUSessionResourceModifyListModRes.list.count == 1,
            "NGAP did not confirm exactly one session modification");
    auto *item = success->PDUSessionResourceModifyListModRes.list.array[0];
    require(item->pDUSessionID == psi, "NGAP modify response differs in PSI");
    auto transfer = asn::WrapUnique(codec::Decode<ASN_NGAP_PDUSessionResourceModifyResponseTransfer>(
        asn_DEF_ASN_NGAP_PDUSessionResourceModifyResponseTransfer, item->pDUSessionResourceModifyResponseTransfer),
        asn_DEF_ASN_NGAP_PDUSessionResourceModifyResponseTransfer);
    require(transfer && !transfer->dL_NGU_UP_TNLInformation && !transfer->uL_NGU_UP_TNLInformation,
            "NGAP modify response invented a transport change");
    const auto *flows = transfer->qosFlowAddOrModifyResponseList;
    require(qfi ? flows && flows->list.count == 1 && flows->list.array[0]->qosFlowIdentifier == qfi : !flows,
            "NGAP modify response did not confirm the expected QFI");
}

void N2::modifyUeRate(uint64_t rate) const
{
    auto pdu = makePdu<ASN_NGAP_UEContextModificationRequest>();
    addIds(*pdu);
    addIe<ASN_NGAP_UEAggregateMaximumBitRate_t>(*pdu, asn_DEF_ASN_NGAP_UEAggregateMaximumBitRate,
        ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate, ASN_NGAP_Criticality_ignore, [&](auto &value) {
            asn::SetUnsigned64(rate, value.uEAggregateMaximumBitRateUL);
            asn::SetUnsigned64(rate, value.uEAggregateMaximumBitRateDL);
        });
    send(pdu, ueStream);
    auto response = outcome(40);
    checkIds(response->choice.successfulOutcome->value.choice.UEContextModificationResponse);
}

void N2::paging(uint32_t tmsiValue, uint16_t amfSetId, uint8_t amfPointer) const
{
    auto pdu = makePdu<ASN_NGAP_Paging>();
    addIe<ASN_NGAP_UEPagingIdentity_t>(*pdu, asn_DEF_ASN_NGAP_UEPagingIdentity,
        ASN_NGAP_ProtocolIE_ID_id_UEPagingIdentity, ASN_NGAP_Criticality_ignore, [&](auto &identity) {
            identity.present = ASN_NGAP_UEPagingIdentity_PR_fiveG_S_TMSI;
            auto *tmsi = identity.choice.fiveG_S_TMSI = asn::New<ASN_NGAP_FiveG_S_TMSI>();
            asn::SetBitStringInt<10>(amfSetId, tmsi->aMFSetID);
            asn::SetBitStringInt<6>(amfPointer, tmsi->aMFPointer);
            asn::SetOctetString4(tmsi->fiveG_TMSI, octet4{tmsiValue});
        });
    addIe<ASN_NGAP_TAIListForPaging_t>(*pdu, asn_DEF_ASN_NGAP_TAIListForPaging,
        ASN_NGAP_ProtocolIE_ID_id_TAIListForPaging, ASN_NGAP_Criticality_ignore, [](auto &list) {
            auto *item = asn::New<ASN_NGAP_TAIListForPagingItem>();
            asn::SetOctetString3(item->tAI.pLMNIdentity, octet3{0x99f907});
            asn::SetOctetString3(item->tAI.tAC, octet3{1});
            asn::SequenceAdd(list, item);
        });
    send(pdu, 0);
}

void N2::paging() const
{
    paging(0x11223345, 0x143, 0x2b);
}

void N2::waitForContextReleaseRequest() const
{
    uint16_t stream{};
    auto pdu = receive(0x00, 42, stream);
    auto &request = pdu->choice.initiatingMessage->value.choice.UEContextReleaseRequest;
    checkIds(request);
    const auto *cause = asn::ngap::GetProtocolIe(&request, ASN_NGAP_ProtocolIE_ID_id_Cause);
    require(stream == ueStream && cause && cause->Cause.present == ASN_NGAP_Cause_PR_radioNetwork,
            "expected UE context release request after failed DRB configuration");
}

void N2::releaseContext() const
{
    auto pdu = makePdu<ASN_NGAP_UEContextReleaseCommand>();
    addIe<ASN_NGAP_UE_NGAP_IDs_t>(*pdu, asn_DEF_ASN_NGAP_UE_NGAP_IDs,
        ASN_NGAP_ProtocolIE_ID_id_UE_NGAP_IDs, ASN_NGAP_Criticality_reject, [&](auto &v) {
            v.present = ASN_NGAP_UE_NGAP_IDs_PR_uE_NGAP_ID_pair;
            v.choice.uE_NGAP_ID_pair = asn::New<ASN_NGAP_UE_NGAP_ID_pair>();
            v.choice.uE_NGAP_ID_pair->rAN_UE_NGAP_ID = ranId;
            asn::SetUnsigned64(amfId, v.choice.uE_NGAP_ID_pair->aMF_UE_NGAP_ID);
        });
    addIe<ASN_NGAP_Cause_t>(*pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause,
        ASN_NGAP_Criticality_ignore, [](auto &v) {
            v.present = ASN_NGAP_Cause_PR_nas;
            v.choice.nas = ASN_NGAP_CauseNas_normal_release;
        });
    send(pdu, ueStream);
    auto response = outcome(41);
    checkIds(response->choice.successfulOutcome->value.choice.UEContextReleaseComplete);
    retireResourceByAmf(amfUeId, "ue_context_release", false);
}

// Standard X.691 §11.9.3 length-determinant fix (gnb lib); applied before this process encodes/decodes a reset list.
extern "C" void ngap_partial_reset_aper_length_fix(void);

std::string N2::transportEndpoints() const
{
    sockaddr_storage local{}, peer{};
    socklen_t localLen = sizeof(local), peerLen = sizeof(peer);
    require(getsockname(fd, reinterpret_cast<sockaddr *>(&local), &localLen) == 0,
            "SCTP association local endpoint unavailable");
    require(getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &peerLen) == 0,
            "SCTP association peer endpoint unavailable");
    auto format = [](const sockaddr_storage &addr) {
        require(addr.ss_family == AF_INET, "unexpected SCTP endpoint address family");
        const auto &in = reinterpret_cast<const sockaddr_in &>(addr);
        char ip[INET_ADDRSTRLEN]{};
        require(inet_ntop(AF_INET, &in.sin_addr, ip, sizeof(ip)) != nullptr, "SCTP endpoint format failed");
        return std::string(ip) + ":" + std::to_string(ntohs(in.sin_port));
    };
    return "local=" + format(local) + " peer=" + format(peer);
}

std::string N2::sendOverloadStart(ASN_NGAP_OverloadAction_t action) const
{
    auto pdu = makePdu<ASN_NGAP_OverloadStart>();
    addIe<ASN_NGAP_OverloadResponse_t>(*pdu, asn_DEF_ASN_NGAP_OverloadResponse,
        ASN_NGAP_ProtocolIE_ID_id_AMFOverloadResponse, ASN_NGAP_Criticality_reject, [&](auto &response) {
            response.present = ASN_NGAP_OverloadResponse_PR_overloadAction;
            response.choice.overloadAction = action;
        });
    return sendCaptured(pdu, 0);
}

std::string N2::sendOverloadStop() const
{
    auto pdu = makePdu<ASN_NGAP_OverloadStop>();
    return sendCaptured(pdu, 0);
}

void N2::sendNgResetFor(uint32_t ran, uint64_t amf) const
{
    ngap_partial_reset_aper_length_fix();
    auto pdu = makePdu<ASN_NGAP_NGReset>();
    addIe<ASN_NGAP_Cause_t>(*pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause,
        ASN_NGAP_Criticality_ignore, [](auto &v) {
            v.present = ASN_NGAP_Cause_PR_radioNetwork;
            v.choice.radioNetwork = ASN_NGAP_CauseRadioNetwork_unspecified;
        });
    addIe<ASN_NGAP_ResetType_t>(*pdu, asn_DEF_ASN_NGAP_ResetType, ASN_NGAP_ProtocolIE_ID_id_ResetType,
        ASN_NGAP_Criticality_reject, [&](auto &v) {
            v.present = ASN_NGAP_ResetType_PR_partOfNG_Interface;
            v.choice.partOfNG_Interface = asn::New<ASN_NGAP_UE_associatedLogicalNG_connectionList_t>();
            auto *item = asn::New<ASN_NGAP_UE_associatedLogicalNG_connectionItem_t>();
            item->rAN_UE_NGAP_ID = asn::New<ASN_NGAP_RAN_UE_NGAP_ID_t>();
            *item->rAN_UE_NGAP_ID = ran;
            item->aMF_UE_NGAP_ID = asn::New<ASN_NGAP_AMF_UE_NGAP_ID_t>();
            asn::SetSigned64(amf, *item->aMF_UE_NGAP_ID);
            asn::SequenceAdd(*v.choice.partOfNG_Interface, item);
        });
    send(pdu, 0);
}

void N2::expectNgResetAcknowledgeFor(uint32_t ran, uint64_t amf) const
{
    // Strict Partial ACK matcher: the success response must carry exactly one list item whose AMF and RAN IDs are both
    // present and equal the requested UE. Empty or extra items are refused.
    ngap_partial_reset_aper_length_fix();
    auto response = outcomeNonUe(20);
    auto &ack = response->choice.successfulOutcome->value.choice.NGResetAcknowledge;
    auto *ie = asn::ngap::GetProtocolIe(&ack, ASN_NGAP_ProtocolIE_ID_id_UE_associatedLogicalNG_connectionList);
    require(ie != nullptr, "NG Reset Acknowledge missing the UE-associated list");
    size_t count = 0;
    bool exact = false;
    asn::ForeachItem(ie->UE_associatedLogicalNG_connectionList,
                     [&](ASN_NGAP_UE_associatedLogicalNG_connectionItem_t &item) {
                         ++count;
                         const bool hasAmf = item.aMF_UE_NGAP_ID != nullptr;
                         const bool hasRan = item.rAN_UE_NGAP_ID != nullptr;
                         if (hasAmf && hasRan &&
                             static_cast<uint64_t>(asn::GetSigned64(*item.aMF_UE_NGAP_ID)) == amf &&
                             static_cast<uint32_t>(*item.rAN_UE_NGAP_ID) == ran)
                             exact = true;
                     });
    require(count == 1 && exact, "NG Reset Acknowledge list is not exactly the expected single {amf,ran} item");
    require(retireResourceByAmf(amf, "amf_initiated_partial_reset", true),
            "AMF-initiated Partial Reset ACK for a UE absent from the resource table");
}

void N2::sendNgResetFull() const
{
    ngap_partial_reset_aper_length_fix();
    auto pdu = makePdu<ASN_NGAP_NGReset>();
    addIe<ASN_NGAP_Cause_t>(*pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause,
        ASN_NGAP_Criticality_ignore, [](auto &v) {
            v.present = ASN_NGAP_Cause_PR_radioNetwork;
            v.choice.radioNetwork = ASN_NGAP_CauseRadioNetwork_unspecified;
        });
    addIe<ASN_NGAP_ResetType_t>(*pdu, asn_DEF_ASN_NGAP_ResetType, ASN_NGAP_ProtocolIE_ID_id_ResetType,
        ASN_NGAP_Criticality_reject, [](auto &v) {
            v.present = ASN_NGAP_ResetType_PR_nG_Interface;
            v.choice.nG_Interface = ASN_NGAP_ResetAll_reset_all;
        });
    send(pdu, 0);
}

void N2::expectNgResetAcknowledgeFull() const
{
    ngap_partial_reset_aper_length_fix();
    auto response = outcomeNonUe(20);
    auto &ack = response->choice.successfulOutcome->value.choice.NGResetAcknowledge;
    require(asn::ngap::GetProtocolIe(&ack, ASN_NGAP_ProtocolIE_ID_id_UE_associatedLogicalNG_connectionList) == nullptr,
            "Full NG Reset Acknowledge must not contain a UE-associated list");
    require(activeResourceCount() > 0, "AMF-initiated Full Reset ACK without any active peer resource");
    retireAllResources("amf_initiated_full_reset");
}

void N2::receiveNgResetFull(std::string &rawHex) const
{
    // Read exactly one SCTP record from the gNB on the non-UE signalling association and require it to be the gNB's own
    // initiating NG RESET (procedure 20), not a peer-generated one. Decode with the production codec to confirm the
    // mandatory Cause + ResetType nG-Interface/reset-all, and hand back the raw on-wire bytes for an INDEPENDENT decode.
    require(readable(fd, 20000), "N2 receive deadline while awaiting the gNB NG Reset");
    uint8_t data[8192];
    sctp_sndrcvinfo info{};
    int flags{};
    auto length = sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
    require(length >= 4 && (flags & MSG_EOR) && ntohl(info.sinfo_ppid) == 60, "invalid N2 SCTP record");
    require(info.sinfo_stream == 0, "gNB Full NG Reset must arrive on non-UE signalling stream 0");
    require(data[0] == 0x00 && data[1] == 20, "expected a gNB initiating NGReset (procedure 20)");
    auto pdu = asn::WrapUnique(codec::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, data, length),
                               asn_DEF_ASN_NGAP_NGAP_PDU);
    require(pdu != nullptr, "gNB NG Reset decode failed");
    require(pdu->present == ASN_NGAP_NGAP_PDU_PR_initiatingMessage &&
                pdu->choice.initiatingMessage->procedureCode == ASN_NGAP_ProcedureCode_id_NGReset &&
                pdu->choice.initiatingMessage->value.present == ASN_NGAP_InitiatingMessage__value_PR_NGReset,
            "gNB message is not a NGReset initiating message");
    auto &reset = pdu->choice.initiatingMessage->value.choice.NGReset;
    require(asn::ngap::GetProtocolIe(&reset, ASN_NGAP_ProtocolIE_ID_id_Cause) != nullptr,
            "gNB NG Reset is missing the mandatory Cause");
    auto *rt = asn::ngap::GetProtocolIe(&reset, ASN_NGAP_ProtocolIE_ID_id_ResetType);
    require(rt != nullptr && rt->ResetType.present == ASN_NGAP_ResetType_PR_nG_Interface &&
                rt->ResetType.choice.nG_Interface == ASN_NGAP_ResetAll_reset_all,
            "gNB NG Reset is not a Full nG-Interface/reset-all request");
    rawHex = OctetString::FromArray(data, static_cast<size_t>(length)).toHexString();
}

std::string N2::sendNgResetAckFull() const
{
    ngap_partial_reset_aper_length_fix();
    auto pdu = makePdu<ASN_NGAP_NGResetAcknowledge>(); // no list IE: a legal Full NG Reset Acknowledge
    auto data = codec::EncodeS(asn_DEF_ASN_NGAP_NGAP_PDU, pdu.get());
    require(data.length() >= 4, "unable to encode NG Reset Acknowledge");
    require(sctp_sendmsg(fd, data.data(), data.length(), nullptr, 0, htonl(60), 0, 0, 0, 0) == data.length(),
            "N2 send failed");
    return data.toHexString();
}

// ---- Synthetic-AMF per-UE resource table (real signalling populated, real actions retire) ------------------------
static std::string formatAmfResource(const AmfUeResource &r)
{
    std::ostringstream ss;
    ss << "amf=" << r.amfUeNgapId << ";ran=" << r.ranUeNgapId << ";stream=" << r.stream << ";active="
       << (r.active ? 1 : 0);
    bool first = true;
    for (const auto &[psi, session] : r.sessions)
    {
        ss << (first ? ";" : "|") << "psi=" << psi << ";qfi=" << session.qfi << ";ul=" << session.ulTeid
           << ";dl=" << session.dlTeid;
        first = false;
    }
    return ss.str();
}

void N2::recordUeConnection(uint64_t amfUe, uint32_t ran, uint16_t stream) const
{
    require(m_resources.count(amfUe) == 0,
            "AMF resource table already holds an active NG connection for this AMF-UE-NGAP-ID "
            "(new connection before the old one was actually retired)");
    AmfUeResource resource{};
    resource.amfUeNgapId = amfUe;
    resource.ranUeNgapId = ran;
    resource.stream = stream;
    resource.active = true;
    m_resources.emplace(amfUe, std::move(resource));
}

void N2::recordSession(uint64_t amfUe, int psi, int qfi, uint32_t ulTeidValue, uint32_t dlTeidValue) const
{
    auto it = m_resources.find(amfUe);
    require(it != m_resources.end() && it->second.active,
            "PDU session registered for an unknown or inactive AMF NG connection");
    it->second.sessions[psi] = AmfSessionResource{psi, qfi, ulTeidValue, dlTeidValue};
}

bool N2::retireResourceByAmf(uint64_t amfUe, const char *reason, bool requireFound) const
{
    auto it = m_resources.find(amfUe);
    if (it == m_resources.end())
    {
        require(!requireFound, "expected an active AMF NG connection to retire, but none was present");
        return false;
    }
    m_retiredResources.push_back(AmfRetiredResource{it->second, reason ? reason : "retired"});
    m_resources.erase(it);
    return true;
}

std::string N2::activeResourceOf(uint64_t amfUe) const
{
    auto it = m_resources.find(amfUe);
    if (it == m_resources.end())
        return "absent";
    return formatAmfResource(it->second);
}

bool N2::hasActiveResource(uint64_t amfUe) const
{
    auto it = m_resources.find(amfUe);
    return it != m_resources.end() && it->second.active;
}

std::string N2::resourceTableDigest() const
{
    std::ostringstream ss;
    ss << "count=" << m_resources.size();
    for (const auto &[key, resource] : m_resources)
        ss << "|" << formatAmfResource(resource);
    return ss.str();
}

void N2::requireActiveSessionByTeid(int psi, int qfiValue, uint32_t ulTeidValue, uint32_t dlTeidValue) const
{
    int matches = 0;
    for (const auto &[key, resource] : m_resources)
    {
        (void)key;
        if (!resource.active)
            continue;
        auto it = resource.sessions.find(psi);
        if (it != resource.sessions.end() && it->second.qfi == qfiValue && it->second.ulTeid == ulTeidValue &&
            it->second.dlTeid == dlTeidValue)
            ++matches;
    }
    require(matches == 1,
            "N3 probe is not backed by a unique active AMF session resource (psi/qfi/TEID mapping changed or retired)");
}

void N2::receiveNgResetPartial(std::vector<AmfResetItem> &items, std::string &rawHex) const
{
    ngap_partial_reset_aper_length_fix();
    require(readable(fd, 20000), "N2 receive deadline while awaiting the gNB NG Reset");
    uint8_t data[8192];
    sctp_sndrcvinfo info{};
    int flags{};
    auto length = sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
    require(length >= 4 && (flags & MSG_EOR) && ntohl(info.sinfo_ppid) == 60, "invalid N2 SCTP record");
    require(info.sinfo_stream == 0, "gNB Partial NG Reset must arrive on non-UE signalling stream 0");
    require(data[0] == 0x00 && data[1] == 20, "expected a gNB initiating NGReset (procedure 20)");
    auto pdu = asn::WrapUnique(codec::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, data, length),
                               asn_DEF_ASN_NGAP_NGAP_PDU);
    require(pdu != nullptr, "gNB NG Reset decode failed");
    require(pdu->present == ASN_NGAP_NGAP_PDU_PR_initiatingMessage &&
                pdu->choice.initiatingMessage->procedureCode == ASN_NGAP_ProcedureCode_id_NGReset &&
                pdu->choice.initiatingMessage->value.present == ASN_NGAP_InitiatingMessage__value_PR_NGReset,
            "gNB message is not a NGReset initiating message");
    auto &reset = pdu->choice.initiatingMessage->value.choice.NGReset;
    const auto *cause = asn::ngap::GetProtocolIe(&reset, ASN_NGAP_ProtocolIE_ID_id_Cause);
    require(cause != nullptr, "gNB NG Reset is missing the mandatory Cause");
    require(cause->Cause.present == ASN_NGAP_Cause_PR_radioNetwork &&
                cause->Cause.choice.radioNetwork == ASN_NGAP_CauseRadioNetwork_release_due_to_ngran_generated_reason,
            "gNB NG Reset Cause is not radioNetwork/release-due-to-ngran-generated-reason");
    auto *rt = asn::ngap::GetProtocolIe(&reset, ASN_NGAP_ProtocolIE_ID_id_ResetType);
    require(rt != nullptr && rt->ResetType.present == ASN_NGAP_ResetType_PR_partOfNG_Interface &&
                rt->ResetType.choice.partOfNG_Interface != nullptr,
            "gNB NG Reset is not a Partial partOfNG-Interface request");
    items.clear();
    asn::ForeachItem(*rt->ResetType.choice.partOfNG_Interface,
                     [&](ASN_NGAP_UE_associatedLogicalNG_connectionItem_t &item) {
                         AmfResetItem out{};
                         if (item.aMF_UE_NGAP_ID != nullptr)
                         {
                             out.hasAmf = true;
                             out.amfUeNgapId = asn::GetUnsigned64(*item.aMF_UE_NGAP_ID);
                         }
                         if (item.rAN_UE_NGAP_ID != nullptr)
                         {
                             out.hasRan = true;
                             out.ranUeNgapId = static_cast<uint32_t>(*item.rAN_UE_NGAP_ID);
                         }
                         items.push_back(out);
                     });
    require(!items.empty(), "gNB Partial NG Reset list is empty (SIZE(1..65536) violated)");
    rawHex = OctetString::FromArray(data, length).toHexString();
}

std::string N2::sendNgResetAckItems(const std::vector<AmfResetItem> &items) const
{
    ngap_partial_reset_aper_length_fix();
    require(!items.empty(), "Partial NG Reset Acknowledge list cannot be empty");
    auto pdu = makePdu<ASN_NGAP_NGResetAcknowledge>();
    addIe<ASN_NGAP_UE_associatedLogicalNG_connectionList_t>(*pdu,
        asn_DEF_ASN_NGAP_UE_associatedLogicalNG_connectionList,
        ASN_NGAP_ProtocolIE_ID_id_UE_associatedLogicalNG_connectionList, ASN_NGAP_Criticality_ignore,
        [&](auto &list) {
            for (const auto &source : items)
            {
                auto *item = asn::New<ASN_NGAP_UE_associatedLogicalNG_connectionItem_t>();
                if (source.hasAmf)
                {
                    item->aMF_UE_NGAP_ID = asn::New<ASN_NGAP_AMF_UE_NGAP_ID_t>();
                    asn::SetUnsigned64(source.amfUeNgapId, *item->aMF_UE_NGAP_ID);
                }
                if (source.hasRan)
                {
                    item->rAN_UE_NGAP_ID = asn::New<ASN_NGAP_RAN_UE_NGAP_ID_t>();
                    *item->rAN_UE_NGAP_ID = source.ranUeNgapId;
                }
                asn::SequenceAdd(list, item);
            }
        });
    auto data = codec::EncodeS(asn_DEF_ASN_NGAP_NGAP_PDU, pdu.get());
    require(data.length() >= 4, "unable to encode Partial NG Reset Acknowledge");
    require(sctp_sendmsg(fd, data.data(), data.length(), nullptr, 0, htonl(60), 0, 0, 0, 0) == data.length(),
            "N2 send failed");
    return data.toHexString();
}

std::string N2::retireRequestedResources(const std::vector<AmfResetItem> &items) const
{
    std::ostringstream out;
    const size_t before = m_resources.size();
    size_t retired = 0;
    size_t notFound = 0;
    out << "requested=" << items.size() << ";before=" << before << ";items=[";
    for (size_t i = 0; i < items.size(); ++i)
    {
        const auto &item = items[i];
        if (i)
            out << "|";
        out << "{amf_present=" << (item.hasAmf ? 1 : 0)
            << ";amf=" << (item.hasAmf ? std::to_string(item.amfUeNgapId) : std::string("-"))
            << ";ran_present=" << (item.hasRan ? 1 : 0)
            << ";ran=" << (item.hasRan ? std::to_string(item.ranUeNgapId) : std::string("-"));
        uint64_t matchedKey = 0;
        bool found = false;
        if (item.hasAmf)
        {
            auto it = m_resources.find(item.amfUeNgapId);
            if (it != m_resources.end() && (!item.hasRan || it->second.ranUeNgapId == item.ranUeNgapId))
            {
                matchedKey = it->first;
                found = true;
            }
        }
        else if (item.hasRan)
        {
            for (const auto &[key, resource] : m_resources)
            {
                if (resource.ranUeNgapId == item.ranUeNgapId)
                {
                    require(!found, "ambiguous RAN-UE-NGAP-ID in AMF resource table");
                    matchedKey = key;
                    found = true;
                }
            }
        }
        if (!found)
        {
            ++notFound;
            out << ";action=not_found}";
            continue;
        }
        auto it = m_resources.find(matchedKey);
        const std::string beforeState = formatAmfResource(it->second);
        AmfRetiredResource receipt{it->second, "gnb_partial_reset"};
        m_retiredResources.push_back(receipt);
        m_resources.erase(it);
        ++retired;
        out << ";action=retired;before=" << beforeState << ";after=absent}";
    }
    out << "];retired=" << retired << ";not_found=" << notFound << ";after=" << m_resources.size();
    return out.str();
}

std::string N2::retireAllResources(const char *reason) const
{
    const size_t before = m_resources.size();
    std::ostringstream out;
    out << "before=" << before << ";entries=[";
    bool first = true;
    for (const auto &[key, resource] : m_resources)
    {
        (void)key;
        if (!first)
            out << "|";
        first = false;
        out << formatAmfResource(resource);
        m_retiredResources.push_back(AmfRetiredResource{resource, reason ? reason : "retired"});
    }
    m_resources.clear();
    out << "];retired=" << before << ";after=" << m_resources.size();
    return out.str();
}


void N2::sendReleaseCommandFor(uint32_t ran, uint64_t amf, uint16_t stream) const
{
    auto pdu = makePdu<ASN_NGAP_UEContextReleaseCommand>();
    addIe<ASN_NGAP_UE_NGAP_IDs_t>(*pdu, asn_DEF_ASN_NGAP_UE_NGAP_IDs,
        ASN_NGAP_ProtocolIE_ID_id_UE_NGAP_IDs, ASN_NGAP_Criticality_reject, [&](auto &v) {
            v.present = ASN_NGAP_UE_NGAP_IDs_PR_uE_NGAP_ID_pair;
            v.choice.uE_NGAP_ID_pair = asn::New<ASN_NGAP_UE_NGAP_ID_pair>();
            v.choice.uE_NGAP_ID_pair->rAN_UE_NGAP_ID = ran;
            asn::SetUnsigned64(amf, v.choice.uE_NGAP_ID_pair->aMF_UE_NGAP_ID);
        });
    addIe<ASN_NGAP_Cause_t>(*pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause,
        ASN_NGAP_Criticality_ignore, [](auto &v) {
            v.present = ASN_NGAP_Cause_PR_nas;
            v.choice.nas = ASN_NGAP_CauseNas_normal_release;
        });
    send(pdu, stream);
}

void N2::expectReleaseComplete() const
{
    auto response = outcome(41);
    checkIds(response->choice.successfulOutcome->value.choice.UEContextReleaseComplete);
    retireResourceByAmf(amfUeId, "ue_context_release", false);
}

void N2::expectReleaseCompleteTolerant() const
{
    // While a DRB/reconfiguration transaction is pending the gNB itself may emit a UE Context Release Request first;
    // tolerate such interleaved signalling and keep waiting for the single UE Context Release Complete.
    for (int i = 0; i < 200; ++i)
    {
        require(readable(fd, 20000), "N2 receive deadline while awaiting Release Complete");
        uint8_t data[8192];
        sctp_sndrcvinfo info{};
        int flags{};
        const auto length = sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
        require(length >= 4 && (flags & MSG_EOR), "invalid N2 SCTP record");
        auto pdu = asn::WrapUnique(codec::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, data, length),
                                   asn_DEF_ASN_NGAP_NGAP_PDU);
        require(pdu != nullptr, "production NGAP decode failed");
        if (data[0] == 0x20 && data[1] == 41)
        {
            checkIds(pdu->choice.successfulOutcome->value.choice.UEContextReleaseComplete);
            retireResourceByAmf(amfUeId, "ue_context_release", false);
            return;
        }
        // Ignore interleaved UE Context Release Request (0x00/42) or Error Indication.
    }
    require(false, "did not receive UE Context Release Complete");
}

std::string N2::awaitUniqueReleaseComplete() const
{
    // Fail-closed finite-window audit on ONE peer monotonic clock (nanoseconds, relative to this call's start). After
    // the single expected Complete decode we require a full nominal 600ms quiet window that is ALWAYS bounded by the
    // 15s hard deadline (each wait uses min(remaining quiet, remaining hard)), and record the real decoded receive
    // UE-id pair + sinfo_stream plus the window endpoints so a third party can recompute start/target/hard/end.
    const auto base = std::chrono::steady_clock::now();
    const auto hardDeadline = base + 15s;
    auto relNs = [&](std::chrono::steady_clock::time_point t) -> long long
    {
        return static_cast<long long>(std::chrono::duration_cast<std::chrono::nanoseconds>(t - base).count());
    };
    int complete = 0;
    int releaseRequest = 0;
    int unexpected = 0;
    const char *endReason = "no_complete";
    std::optional<std::chrono::steady_clock::time_point> completeAt;
    std::optional<std::chrono::steady_clock::time_point> quietUntil;
    long long recvRan = -1;
    long long recvAmf = -1;
    long long recvStream = -1;
    while (std::chrono::steady_clock::now() < hardDeadline)
    {
        const auto now = std::chrono::steady_clock::now();
        auto waitMs = std::chrono::duration_cast<std::chrono::milliseconds>(hardDeadline - now).count();
        if (quietUntil)
        {
            const auto leftQuiet = std::chrono::duration_cast<std::chrono::milliseconds>(*quietUntil - now).count();
            if (leftQuiet <= 0)
            {
                endReason = "quiet_full";
                break;
            }
            if (leftQuiet < waitMs)
                waitMs = leftQuiet;
        }
        if (waitMs < 1)
            waitMs = 1;
        if (!readable(fd, static_cast<int>(waitMs)))
        {
            if (quietUntil)
            {
                endReason = "quiet_full";
                break; // full nominal quiet window after the single Complete elapsed
            }
            continue;
        }
        uint8_t data[8192];
        sctp_sndrcvinfo info{};
        int flags{};
        const auto length = sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
        require(length >= 4 && (flags & MSG_EOR), "invalid N2 SCTP record during release audit");
        auto pdu = asn::WrapUnique(codec::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, data, length),
                                   asn_DEF_ASN_NGAP_NGAP_PDU);
        require(pdu != nullptr, "production NGAP decode failed during release audit");
        const uint8_t category = data[0];
        const uint8_t procedure = data[1];
        if (category == 0x20 && procedure == 41)
        {
            auto &comp = pdu->choice.successfulOutcome->value.choice.UEContextReleaseComplete;
            checkIds(comp);
            require(info.sinfo_stream == ueStream, "Release Complete arrived on the wrong SCTP stream");
            const auto *ranIe = asn::ngap::GetProtocolIe(&comp, ASN_NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID);
            const auto *amfIe = asn::ngap::GetProtocolIe(&comp, ASN_NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID);
            require(ranIe != nullptr && amfIe != nullptr, "Release Complete missing UE id IEs");
            recvRan = static_cast<long long>(ranIe->RAN_UE_NGAP_ID);
            recvAmf = static_cast<long long>(asn::GetUnsigned64(amfIe->AMF_UE_NGAP_ID));
            recvStream = static_cast<long long>(info.sinfo_stream);
            ++complete;
            require(complete == 1, "duplicate UE Context Release Complete in the pending-activity window");
            completeAt = std::chrono::steady_clock::now();
            quietUntil = *completeAt + 600ms;
        }
        else if (category == 0x00 && procedure == 42)
        {
            auto &request = pdu->choice.initiatingMessage->value.choice.UEContextReleaseRequest;
            const auto *ran = asn::ngap::GetProtocolIe(&request, ASN_NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID);
            require(ran && ran->RAN_UE_NGAP_ID == ranId, "interleaved Release Request names a different RAN UE NGAP ID");
            require(info.sinfo_stream == ueStream, "interleaved Release Request on the wrong SCTP stream");
            ++releaseRequest;
        }
        else if (category == 0x20 && procedure == 29)
        {
            require(false, "DRB setup transaction surfaced a Setup Response during UE Context Release");
        }
        else
        {
            ++unexpected;
        }
    }
    require(complete == 1, "expected exactly one UE Context Release Complete within the release window");
    require(unexpected == 0, "unexpected NGAP message observed during the pending-activity release window");
    long long startNs = -1;
    long long targetNs = -1;
    const long long hardNs = relNs(hardDeadline);
    const long long endNs = relNs(std::chrono::steady_clock::now());
    if (completeAt)
    {
        startNs = relNs(*completeAt);
        targetNs = startNs + 600LL * 1000 * 1000;
        if (std::strcmp(endReason, "quiet_full") != 0)
            endReason = "hard_deadline";
    }
    std::ostringstream summary;
    summary << "complete=" << complete << " release-request=" << releaseRequest
            << " unexpected=" << unexpected
            << " window_start_ns=" << startNs << " window_target_ns=" << targetNs
            << " window_hard_ns=" << hardNs << " window_end_ns=" << endNs
            << " end=" << endReason
            << " recv_ran=" << recvRan << " recv_amf=" << recvAmf << " recv_stream=" << recvStream;
    return summary.str();
}

void N2::expectErrorIndication() const
{
    uint16_t stream{};
    auto pdu = receive(0x00, ASN_NGAP_ProcedureCode_id_ErrorIndication, stream);
    require(pdu->present == ASN_NGAP_NGAP_PDU_PR_initiatingMessage &&
                pdu->choice.initiatingMessage->value.present == ASN_NGAP_InitiatingMessage__value_PR_ErrorIndication,
            "expected an NGAP Error Indication for the wrong-association request");
}

void N2::drainPending(int timeout) const
{
    // Discard already-delivered NGAP records (for example a trailing Registration Complete uplift) before a strict
    // receive so the next expected message is not preceded by an unrelated one.
    while (readable(fd, timeout))
    {
        uint8_t data[8192];
        sctp_sndrcvinfo info{};
        int flags{};
        sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
    }
}

namespace security = nr::ue::nas_enc;
namespace keys = nr::ue::keys;

constexpr char supi[] = "imsi-999700000070001";
constexpr char testKey[] = "00112233445566778899aabbccddeeff";
constexpr char testOpc[] = "ffeeddccbbaa99887766554433221100";
constexpr Plmn plmn{999, 70, false};
constexpr auto nia2 = nas::ETypeOfIntegrityProtectionAlgorithm::IA2_128;
constexpr auto nea2 = nas::ETypeOfCipheringAlgorithm::EA2_128;

static OctetString encodeNas(const nas::NasMessage &msg)
{
    OctetString result;
    nas::EncodeNasMessage(msg, result);
    return result;
}

template <typename T> std::unique_ptr<T> expectNas(const OctetString &bytes)
{
    auto base = nas::DecodeNasMessage(OctetView(bytes));
    auto *typed = dynamic_cast<T *>(base.get());
    require(typed != nullptr, "unexpected NAS message type");
    base.release();
    return std::unique_ptr<T>(typed);
}

class NasPeer
{
    N2 &n2;
    nr::ue::NasSecurityContext securityContext{};
    uint8_t dlCount{};
    uint8_t ulCount{};
    uint8_t m_lastUplinkCount{};
    int m_restoredKeyCount{};

    OctetString protectedDownlink(const nas::PlainMmMessage &msg, bool newContext = false)
    {
        nr::ue::NasCount count{};
        count.sqn = dlCount++;
        auto bytes = encodeNas(msg);
        if (!newContext)
            crypto::EncryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 1, bytes, securityContext.keys.kNasEnc);
        nas::SecuredMmMessage envelope{};
        envelope.epd = nas::EExtendedProtocolDiscriminator::MOBILITY_MANAGEMENT_MESSAGES;
        envelope.sht = newContext ? nas::ESecurityHeaderType::INTEGRITY_PROTECTED_WITH_NEW_SECURITY_CONTEXT
                                  : nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED;
        envelope.sequenceNumber = count.sqn;
        envelope.messageAuthenticationCode =
            octet4{security::ComputeMac(nia2, count, true, false, securityContext.keys.kNasInt, bytes)};
        envelope.plainNasMessage = std::move(bytes);
        return encodeNas(envelope);
    }

    template <typename T> std::unique_ptr<T> protectedUplink(bool newContext = false)
    {
        auto envelope = expectNas<nas::SecuredMmMessage>(n2.uplink());
        auto expected = newContext ? nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_SECURITY_CONTEXT
                                   : nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED;
        nr::ue::NasCount count{};
        count.sqn = ulCount++;
        require(envelope->sht == expected && envelope->sequenceNumber == count.sqn, "unexpected NAS security header or COUNT");
        auto mac = security::ComputeMac(nia2, count, true, true, securityContext.keys.kNasInt, envelope->plainNasMessage);
        require(mac == static_cast<uint32_t>(envelope->messageAuthenticationCode), "uplink NAS integrity check failed");
        crypto::DecryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 0, envelope->plainNasMessage,
                            securityContext.keys.kNasEnc);
        return expectNas<T>(envelope->plainNasMessage);
    }

    OctetString wrapSm(const nas::SmMessage &msg)
    {
        nas::DlNasTransport transport;
        transport.payloadContainerType.payloadContainerType = nas::EPayloadContainerType::N1_SM_INFORMATION;
        transport.payloadContainer = nas::IEPayloadContainer{encodeNas(msg)};
        transport.pduSessionId = nas::IEPduSessionIdentity2{static_cast<uint8_t>(msg.pduSessionId)};
        return protectedDownlink(transport);
    }

  public:
    explicit NasPeer(N2 &n2) : n2(n2) {}

    bool registerUe(const std::string &scenario, const std::string &supiOverride = "",
                    uint32_t tmsiOverride = 0, const std::string &keyFile = "as-reference.key",
                    const std::string &randHex = "6f584897e4e3b7a52317dbb50a9442e1")
    {
        const char *fixture = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
        const bool registrationFixture = fixture && std::strncmp(fixture, "registration-", 13) == 0;
        const bool inListFixture = registrationFixture && std::strcmp(fixture, "registration-in-list") == 0;

        auto registration = expectNas<nas::RegistrationRequest>(n2.initial());
        require(registration->registrationType.registrationType == nas::ERegistrationType::INITIAL_REGISTRATION &&
                    registration->mobileIdentity.type == nas::EIdentityType::SUCI && registration->ueSecurityCapability &&
                    !registration->requestedNSSAI,
                "unexpected Initial Registration Request after gNB slice selection");

        auto rand = OctetString::FromHex(randHex);
        auto sqn = OctetString::FromHex("000000000021");
        auto amf = OctetString::FromHex("8000");
        auto milenage = crypto::milenage::Calculate(OctetString::FromHex(testOpc), OctetString::FromHex(testKey),
                                                    rand, sqn, amf);
        auto sqnMasked = OctetString::Xor(sqn, milenage.ak);
        auto autn = sqnMasked.copy();
        autn.append(amf);
        autn.append(milenage.mac_a);
        nas::AuthenticationRequest authentication;
        authentication.ngKSI.ksi = 1;
        authentication.abba = nas::IEAbba{OctetString::FromSpare(2)};
        authentication.authParamRAND = nas::IEAuthenticationParameterRand{rand.copy()};
        authentication.authParamAUTN = nas::IEAuthenticationParameterAutn{std::move(autn)};
        n2.downlink(encodeNas(authentication));
        auto response = expectNas<nas::AuthenticationResponse>(n2.uplink());
        const std::string snn = "5G:mnc070.mcc999.3gppnetwork.org";
        auto res = keys::CalculateResStar(OctetString::Concat(milenage.ck, milenage.ik), snn, rand, milenage.res);
        require(response->authenticationResponseParameter && response->authenticationResponseParameter->rawData == res,
                "5G-AKA RES* did not match the fixed synthetic subscription");

        nr::ue::UeConfig config{};
        config.supi = Supi::Parse(supiOverride.empty() ? std::string(supi) : supiOverride);
        securityContext.keys.abba = OctetString::FromSpare(2);
        securityContext.keys.kAusf = keys::CalculateKAusfFor5gAka(milenage.ck, milenage.ik, snn, sqnMasked);
        securityContext.integrity = nia2;
        securityContext.ciphering = nea2;
        keys::DeriveKeysSeafAmf(config, plmn, securityContext);
        keys::DeriveNasKeys(securityContext);
        nas::SecurityModeCommand command;
        command.ngKsi.ksi = 1;
        command.selectedNasSecurityAlgorithms.integrity = nia2;
        command.selectedNasSecurityAlgorithms.ciphering = nea2;
        command.replayedUeSecurityCapabilities = *registration->ueSecurityCapability;
        n2.downlink(protectedDownlink(command, true));
        const auto smcCount = ulCount;
        protectedUplink<nas::SecurityModeComplete>(true);
        std::cout << "NR-NAS-AUTHENTICATION-SECURITY 5G-AKA NEA2 NIA2" << std::endl;

        // Independent serialization of Annex A.9 at the core side, using the COUNT just verified against NAS.
        OctetString s = OctetString::FromHex("6e000000000004010001");
        s.data()[4] = smcCount;
        auto gnbKey = crypto::HmacSha256(securityContext.keys.kAmf, s);
        if (scenario == "wrong-key")
            gnbKey.data()[0] ^= 0x01;
        if ((scenario == "success" || scenario == "full"))
        {
            // The fixture subprocess runs in the harness's private directory with synthetic keys only.
            std::ofstream reference(keyFile, std::ios::binary);
            reference.write(reinterpret_cast<const char *>(gnbKey.data()), gnbKey.length());
            require(reference.good(), "unable to save synthetic AS oracle key");
        }
        nas::RegistrationAccept accept;
        accept.registrationResult.registrationResult = nas::E5gsRegistrationResult::THREEGPP_ACCESS;
        accept.mobileIdentity.emplace();
        accept.mobileIdentity->type = nas::EIdentityType::GUTI;
        accept.mobileIdentity->gutiOrTmsi = GutiMobileIdentity{plmn, 1, 1, 1, octet4{tmsiOverride ? tmsiOverride : 0x11223344u}};
        accept.allowedNSSAI.emplace();
        accept.allowedNSSAI->sNssais.emplace_back(1, std::nullopt, std::nullopt, std::nullopt);
        accept.taiList.emplace();
        {
            nas::VPartialTrackingAreaIdentityList partial;
            partial.present = 0;
            std::vector<octet3> tacs{octet3{0, 0, 1}};
            if (inListFixture)
                tacs.push_back(octet3{0, 0, 2});
            partial.list00.emplace(nas::VPlmn{999, 70, false}, std::move(tacs));
            accept.taiList->list.push_back(std::move(partial));
        }
        if (registrationFixture)
            accept.t3512Value = nas::IEGprsTimer3{5, nas::EGprsTimerValueUnit3::MULTIPLES_OF_2SEC};
        auto registrationAccept = protectedDownlink(accept);
        n2.initialContext(gnbKey, scenario.empty() ? OctetString{} : registrationAccept.copy(), scenario);
        if (scenario == "protected-mac")
        {
            require(!n2.waitForUplink(500), "modified protected Registration Accept caused unexpected N2 delivery");
            std::cout << "NR-PROTECTED-REGISTRATION-REJECTED" << std::endl;
            n2.releaseContext();
            return false;
        }
        if (!scenario.empty() && scenario != "success" && scenario != "full")
            return false;
        std::cout << "NR-INITIAL-CONTEXT-CONFIRMED UL-NAS-SMC-COUNT=" << static_cast<int>(smcCount) << std::endl;
        if (scenario.empty())
            n2.downlink(registrationAccept);
        protectedUplink<nas::RegistrationComplete>();
        std::cout << "NR-PRODUCTION-REGISTRATION" << std::endl;
        return true;
    }

    int receiveEstablishment(int psi, const char *dnn, int ipType = 1)
    {
        auto transport = protectedUplink<nas::UlNasTransport>();
        auto request = expectNas<nas::PduSessionEstablishmentRequest>(transport->payloadContainer.data);
        require(transport->payloadContainerType.payloadContainerType == nas::EPayloadContainerType::N1_SM_INFORMATION &&
                    transport->pduSessionId && transport->pduSessionId->value == psi && request->pduSessionId == psi &&
                    transport->dnn && transport->dnn->apn == nas::IEDnn{std::string(dnn)}.apn &&
                    transport->sNssai && transport->sNssai->sst == 1 &&
                    request->pduSessionType && static_cast<int>(request->pduSessionType->pduSessionType) == ipType,
                "PDU session request PSI, profile, DNN or slice mismatch");
        return request->pti;
    }

    uint32_t establish(int psi, int pti, const char *dnn, const OctetString &address, bool full,
                       const std::string &scenario = {}, int ipType = 1, uint32_t ulTeidValue = 0)
    {
        nas::PduSessionEstablishmentAccept accept;
        accept.pduSessionId = psi;
        accept.pti = pti;
        const auto type = static_cast<nas::EPduSessionType>(ipType);
        accept.selectedPduSessionType.pduSessionType = type;
        accept.selectedSscMode.sscMode = nas::ESscMode::SSC_MODE_1;
        accept.pduAddress = nas::IEPduAddress{type, address.copy()};
        auto rules = OctetString::FromHex(full ? "0100063130010120" : "0100033020");
        const int qfi = sessionQfi(psi, full);
        rules.appendOctet(scenario == "drb-nas-qfi" ? qfi + 1 : qfi);
        accept.authorizedQoSRules = nas::IEQoSRules{std::move(rules)};
        accept.sessionAmbr = nas::IESessionAmbr{nas::EUnitForSessionAmbr::MULT_4Kbps, octet2{1},
                                                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{1}};
        const auto rates = fixtureSessionRate(psi);
        if (rateFixture())
            accept.sessionAmbr = nas::IESessionAmbr{
                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{static_cast<uint32_t>(rates.downlink / 1000)},
                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{static_cast<uint32_t>(rates.uplink / 1000)}};
        accept.sNssai.emplace(1, std::nullopt, std::nullopt, std::nullopt);
        accept.dnn.emplace(std::string(dnn));
        auto teid = n2.sessionSetup(psi, wrapSm(accept), !scenario.empty(), full, true,
                                    scenario == "drb-release-config", ipType, false, ulTeidValue);
        if (!scenario.empty())
            return 0;
        const auto ueRates = fixtureUeRate();
        std::cout << "NR-PDU-SESSION psi=" << psi << " dnn=" << dnn << " sst=1 ul-teid="
                  << (ulTeidValue ? ulTeidValue : ulTeid(psi))
                  << " dl-teid=" << teid << " qfi=" << qfi << " ue-ambr-bps-ul-dl=" << ueRates.uplink
                  << "/" << ueRates.downlink << " session-ambr-bps-ul-dl=" << rates.uplink << "/" << rates.downlink
                  << std::endl;
        return teid;
    }

    // Send a DRB setup request for a session that should reach a genuine PDU-session-established state, but do NOT
    // await its terminal Response. The pending-activity campaign uses this to inject a UE Context Release Command
    // while the gNB's DRB reconfiguration transaction is still live (the relay holds the RRCReconfiguration).
    void establishDeferred(int psi, int pti, const char *dnn, const OctetString &address, bool full, int ipType = 1)
    {
        nas::PduSessionEstablishmentAccept accept;
        accept.pduSessionId = psi;
        accept.pti = pti;
        const auto type = static_cast<nas::EPduSessionType>(ipType);
        accept.selectedPduSessionType.pduSessionType = type;
        accept.selectedSscMode.sscMode = nas::ESscMode::SSC_MODE_1;
        accept.pduAddress = nas::IEPduAddress{type, address.copy()};
        auto rules = OctetString::FromHex(full ? "0100063130010120" : "0100033020");
        rules.appendOctet(sessionQfi(psi, full));
        accept.authorizedQoSRules = nas::IEQoSRules{std::move(rules)};
        accept.sessionAmbr = nas::IESessionAmbr{nas::EUnitForSessionAmbr::MULT_4Kbps, octet2{1},
                                                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{1}};
        accept.sNssai.emplace(1, std::nullopt, std::nullopt, std::nullopt);
        accept.dnn.emplace(std::string(dnn));
        n2.sessionSetup(psi, wrapSm(accept), false, full, true, false, ipType, /*deferResponse=*/true);
    }

    template <typename T> std::unique_ptr<T> protectedUplinkInitial()
    {
        auto envelope = expectNas<nas::SecuredMmMessage>(n2.initial());
        require(envelope->sht == nas::ESecurityHeaderType::INTEGRITY_PROTECTED,
                "initial Service Request is not integrity protected without ciphering");
        nr::ue::NasCount count{};
        count.sqn = ulCount++;
        require(envelope->sequenceNumber == count.sqn, "unexpected Service Request NAS COUNT");
        auto mac = security::ComputeMac(nia2, count, true, true, securityContext.keys.kNasInt,
                                        envelope->plainNasMessage);
        require(mac == static_cast<uint32_t>(envelope->messageAuthenticationCode),
                "Service Request NAS integrity check failed");
        m_lastUplinkCount = count.sqn;
        return expectNas<T>(envelope->plainNasMessage);
    }

    OctetString deriveGnbKey(uint8_t count) const
    {
        OctetString s = OctetString::FromHex("6e000000000004010001");
        s.data()[4] = count;
        return crypto::HmacSha256(securityContext.keys.kAmf, s);
    }

    std::unique_ptr<nas::ServiceRequest> receiveServiceRequestMessage(bool mobileTerminated, int psi)
    {
        auto request = protectedUplinkInitial<nas::ServiceRequest>();
        if ((!request->pduSessionStatus || !request->uplinkDataStatus) && request->nasMessageContainer)
        {
            nr::ue::NasCount count{};
            count.sqn = m_lastUplinkCount;
            auto inner = request->nasMessageContainer->data.copy();
            crypto::DecryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 0, inner,
                                securityContext.keys.kNasEnc);
            request = expectNas<nas::ServiceRequest>(inner);
        }
        const auto &identity = request->tmsi;
        require(identity.type == nas::EIdentityType::TMSI && identity.gutiOrTmsi.amfSetId == 1 &&
                    identity.gutiOrTmsi.amfPointer == 1 && identity.gutiOrTmsi.tmsi == octet4{0x11223344},
                "Service Request 5G-S-TMSI does not match the registered UE");
        require(request->ngKSI.ksi == 1, "Service Request ngKSI mismatch");
        require(request->pduSessionStatus && request->pduSessionStatus->psi.test(psi),
                "Service Request PDU session status lost the established session");
        if (mobileTerminated)
            require(request->serviceType.serviceType == nas::EServiceType::MOBILE_TERMINATED_SERVICES,
                    "paging response used the wrong Service type");
        else
        {
            require(request->serviceType.serviceType == nas::EServiceType::DATA,
                    "uplink data used the wrong Service type");
            require(request->uplinkDataStatus && request->uplinkDataStatus->psi.test(psi),
                    "Service Request uplink data status lost the pending session");
        }
        return request;
    }

    void receiveServiceRequest(bool mobileTerminated, int psi)
    {
        receiveServiceRequestMessage(mobileTerminated, psi);
        const auto key = deriveGnbKey(m_lastUplinkCount);
        char keyName[64];
        std::snprintf(keyName, sizeof(keyName), "as-reference-restored-%03d.key", ++m_restoredKeyCount);
        std::ofstream reference(keyName, std::ios::binary);
        reference.write(reinterpret_cast<const char *>(key.data()), key.length());
        require(reference.good(), "unable to save synthetic restored AS key");
        reference.close();
        nas::ServiceAccept accept;
        auto acceptPdu = protectedDownlink(accept);
        n2.initialContext(key, acceptPdu, "success");
        std::cout << "NR-SERVICE-ACCEPT-CONFIRMED psi=" << psi << std::endl;
    }

    void rejectServiceRequest(int psi)
    {
        receiveServiceRequestMessage(false, psi);
        const auto key = deriveGnbKey(m_lastUplinkCount);
        nas::ServiceReject reject;
        reject.mmCause.value = nas::EMmCause::CONGESTION;
        auto rejectPdu = protectedDownlink(reject);
        n2.initialContext(key, rejectPdu, "success");
        std::this_thread::sleep_for(1s);
        std::cout << "NR-SERVICE-REJECT-OBSERVED psi=" << psi << std::endl;
    }

    void timeoutServiceRequest(int psi)
    {
        receiveServiceRequestMessage(false, psi);
        std::this_thread::sleep_for(16s);
        std::cout << "NR-SERVICE-REQUEST-TIMEOUT-OBSERVED psi=" << psi << std::endl;
    }

    void runIdleScenario(const char *scenario, bool full, int upf)
    {
        require(full, "idle restoration requires profile 2");
        const bool paging = std::strcmp(scenario, "service-request-paging") == 0 ||
                            std::strcmp(scenario, "service-request-wrong-identity") == 0;
        const bool wrongIdentity = std::strcmp(scenario, "service-request-wrong-identity") == 0;
        const bool repeat = std::strcmp(scenario, "service-request-repeat") == 0;
        const bool duplicate = std::strcmp(scenario, "service-request-duplicate") == 0;
        const bool timeout = std::strcmp(scenario, "service-request-timeout") == 0;
        const bool reject = std::strcmp(scenario, "service-request-reject") == 0;
        const bool rrcReject = std::strcmp(scenario, "service-request-rrc-reject") == 0;
        const bool rlf = std::strcmp(scenario, "radio-link-failure-recovery") == 0;
        const int cycles = repeat ? 10 : 1;

        int pti = receiveEstablishment(1, "alpha");
        uint32_t teid = establish(1, pti, "alpha", OctetString::FromHex("0a460102"), true);
        auto traffic = std::make_unique<Traffic>(upf, teid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                 sessionQfi(1, true), 15000);
        traffic->uplink("before-idle");
        traffic->downlink("before-idle");

        if (rlf)
        {
            // The script blacks out RLS heartbeats until both the real gNB and UE detect the radio link failure. The
            // gNB then sends a UE Context Release Request, which the AMF completes before a Paging restores the session.
            std::cout << "NR-RLF-ARM" << std::endl;
            require(readable(STDIN_FILENO, 90000) && std::cin.get() == 'r',
                    "rlf fixture did not request recovery");
            n2.waitForContextReleaseRequest();
            n2.releaseContext();
            n2.paging(0x11223344, 1, 1);
            receiveServiceRequest(true, 1);
            uint32_t restoredTeid = n2.sessionSetup(1, OctetString{}, false, true, true);
            require(restoredTeid != teid, "restored session reused the old downlink TEID");
            std::cout << "NR-PDU-SESSION-RESTORED psi=1 dnn=alpha sst=1 ul-teid=" << ulTeid(1)
                      << " dl-teid=" << restoredTeid << " qfi=" << sessionQfi(1, true) << std::endl;
            // The session is restored on the fresh radio epoch. Pause so the relay can replay the captured
            // old-epoch SRB1/DRB frames through the current association, then continue with fresh traffic.
            std::cout << "NR-RLF-RESTORED-ARMED" << std::endl;
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 's',
                    "rlf fixture did not acknowledge the stale-frame injection window");
            traffic.reset();
            traffic = std::make_unique<Traffic>(upf, restoredTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                sessionQfi(1, true), 15000);
            traffic->uplink("after-rlf");
            traffic->downlink("after-rlf");
            std::cout << "NR-IDLE-SERVICE-RESTORED n=1 psi=1" << std::endl;
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'q',
                    "rlf fixture cleanup acknowledgement missing");
            return;
        }

        if (rrcReject)
        {
            // The UE's first RRCSetupRequest for the Service Request is answered with a valid RRCReject by the relay, so
            // the NAS Service Request is never transmitted and the peer legitimately never sees it. After the script
            // confirms the UE aborted, a second uplink triggers a normal Service Request and the same PSI is restored.
            n2.releaseContext();
            std::cout << "NR-CM-IDLE-READY n=1" << std::endl;
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'i',
                    "rrc-reject fixture did not observe the released RRC connection");
            traffic->triggerUplink("rrc-reject-trigger");
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'r',
                    "rrc-reject fixture did not request recovery");
            // A specification-correct mobile-terminated Service Request restores the retained session after the abort.
            n2.paging(0x11223344, 1, 1);
            receiveServiceRequest(true, 1);
            uint32_t restoredTeid = n2.sessionSetup(1, OctetString{}, false, true, true);
            require(restoredTeid != teid, "restored session reused the old downlink TEID");
            std::cout << "NR-PDU-SESSION-RESTORED psi=1 dnn=alpha sst=1 ul-teid=" << ulTeid(1)
                      << " dl-teid=" << restoredTeid << " qfi=" << sessionQfi(1, true) << std::endl;
            traffic.reset();
            traffic = std::make_unique<Traffic>(upf, restoredTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                sessionQfi(1, true), 15000);
            traffic->uplink("after-rrc-reject");
            traffic->downlink("after-rrc-reject");
            std::cout << "NR-IDLE-SERVICE-RESTORED n=1 psi=1" << std::endl;
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'q',
                    "rrc-reject fixture cleanup acknowledgement missing");
            return;
        }

        if (timeout || reject)
        {
            n2.releaseContext();
            std::cout << "NR-CM-IDLE-READY n=1" << std::endl;
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'i',
                    "idle negative fixture did not observe the released RRC connection");
            traffic->triggerUplink("idle-trigger");
            if (reject)
                rejectServiceRequest(1);
            else
                timeoutServiceRequest(1);
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'q',
                    "idle negative fixture cleanup acknowledgement missing");
            return;
        }
        bool staleChecked = false;

        for (int cycle = 1; cycle <= cycles; ++cycle)
        {
            n2.releaseContext();
            std::cout << "NR-CM-IDLE-READY n=" << cycle << std::endl;
            require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'i',
                    "idle fixture did not observe the released RRC connection");

            if (wrongIdentity && cycle == 1)
            {
                n2.paging(0x11223344u + 1, 1, 1);
                require(!n2.waitForInitial(700), "wrong paging identity triggered access");
                std::cout << "NR-PAGING-WRONG-IDENTITY-IGNORED" << std::endl;
            }

            const bool mobileTerminated = repeat ? (cycle % 2 == 0) : paging;
            if (mobileTerminated)
                n2.paging(0x11223344, 1, 1);
            else if (duplicate)
            {
                traffic->triggerUplink("idle-trigger-1");
                traffic->triggerUplink("idle-trigger-2");
            }
            else
                traffic->triggerUplink("idle-trigger");

            receiveServiceRequest(mobileTerminated, 1);
            if (duplicate)
            {
                require(!n2.waitForInitial(400), "duplicate trigger caused another access");
                std::cout << "NR-DUPLICATE-TRIGGER-MERGED" << std::endl;
            }
            uint32_t restoredTeid = n2.sessionSetup(1, OctetString{}, false, true, true);
            require(restoredTeid != teid, "restored session reused the old downlink TEID");
            std::cout << "NR-PDU-SESSION-RESTORED psi=1 dnn=alpha sst=1 ul-teid=" << ulTeid(1)
                      << " dl-teid=" << restoredTeid << " qfi=" << sessionQfi(1, true)
                      << " ue-ambr-bps-ul-dl=" << fixtureUeRate().uplink << "/" << fixtureUeRate().downlink
                      << " session-ambr-bps-ul-dl=" << fixtureSessionRate(1).uplink << "/"
                      << fixtureSessionRate(1).downlink << std::endl;
            traffic.reset();
            traffic = std::make_unique<Traffic>(upf, restoredTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                sessionQfi(1, true), 15000);
            traffic->uplink("after-restore-" + std::to_string(cycle));
            traffic->downlink("after-restore-" + std::to_string(cycle));
            if (!staleChecked)
            {
                traffic->downlink("stale-old-teid", false, teid);
                staleChecked = true;
            }
            std::cout << "NR-IDLE-SERVICE-RESTORED n=" << cycle << " psi=1" << std::endl;
            teid = restoredTeid;
        }

        require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'q',
                "idle fixture cleanup acknowledgement missing");
    }

    std::unique_ptr<nas::RegistrationRequest> receiveRegistrationUpdate(const std::string &scenario, int psi)
    {
        const bool periodic = scenario == "registration-periodic";
        auto outer = protectedUplinkInitial<nas::RegistrationRequest>();
        const auto expectedType = periodic ? nas::ERegistrationType::PERIODIC_REGISTRATION_UPDATING
                                           : nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING;
        require(outer->registrationType.registrationType == expectedType,
                "Registration Update used the wrong registration type");
        require(outer->nasKeySetIdentifier.ksi == 1 &&
                    outer->nasKeySetIdentifier.tsc == nas::ETypeOfSecurityContext::NATIVE_SECURITY_CONTEXT,
                "Registration Update carried an incorrect ngKSI");
        require(outer->mobileIdentity.type == nas::EIdentityType::GUTI,
                "Registration Update did not identify the registered UE");

        std::unique_ptr<nas::RegistrationRequest> request = std::move(outer);
        if (request->nasMessageContainer)
        {
            nr::ue::NasCount count{};
            count.sqn = m_lastUplinkCount;
            auto inner = request->nasMessageContainer->data.copy();
            crypto::DecryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 0, inner,
                                securityContext.keys.kNasEnc);
            request = expectNas<nas::RegistrationRequest>(inner);
        }

        require(request->registrationType.registrationType == expectedType,
                "protected Registration Update content has the wrong type");
        require(request->nasKeySetIdentifier.ksi == 1,
                "protected Registration Update content has the wrong ngKSI");
        require(request->pduSessionStatus && request->pduSessionStatus->psi.test(psi),
                "Registration Update PDU Session Status lost the established session");
        require(periodic ? !request->mmCapability.has_value() : request->mmCapability.has_value(),
                "Registration Update included the wrong MM capability set");
        if (!periodic)
        {
            require(request->lastVisitedRegisteredTai &&
                        static_cast<int>(request->lastVisitedRegisteredTai->trackingAreaCode) == 1,
                    "Mobility Registration Update lost the last visited registered TAI");
        }

        std::cout << "NR-REGISTRATION-REQUEST type="
                  << (periodic ? "periodic" : "mobility") << " ksi="
                  << request->nasKeySetIdentifier.ksi << " count=" << static_cast<int>(m_lastUplinkCount)
                  << " psi=" << psi << std::endl;
        return request;
    }

    void answerRegistrationUpdate(const std::string &scenario, int psi)
    {
        receiveRegistrationUpdate(scenario, psi);
        const auto key = deriveGnbKey(m_lastUplinkCount);

        nas::RegistrationAccept accept;
        accept.registrationResult.registrationResult = nas::E5gsRegistrationResult::THREEGPP_ACCESS;
        accept.allowedNSSAI.emplace();
        accept.allowedNSSAI->sNssais.emplace_back(1, std::nullopt, std::nullopt, std::nullopt);
        accept.taiList.emplace();
        {
            nas::VPartialTrackingAreaIdentityList partial;
            partial.present = 0;
            const bool periodic = scenario == "registration-periodic";
            std::vector<octet3> tacs{octet3{0, 0, static_cast<uint8_t>(periodic ? 1 : 2)}};
            partial.list00.emplace(nas::VPlmn{999, 70, false}, std::move(tacs));
            accept.taiList->list.push_back(std::move(partial));
        }
        accept.t3512Value = nas::IEGprsTimer3{5, nas::EGprsTimerValueUnit3::MULTIPLES_OF_2SEC};

        auto acceptPdu = protectedDownlink(accept);
        n2.initialContext(key, acceptPdu, "success");
        std::cout << "NR-REGISTRATION-" << (scenario == "registration-periodic" ? "PERIODIC" : "MOBILITY")
                  << "-CONFIRMED psi=" << psi << std::endl;
    }

    void runRegistrationScenario(const char *scenario, bool full, int upf)
    {
        require(full, "registration update requires profile 2");
        const std::string name = scenario;
        const bool periodic = name == "registration-periodic";
        const bool inList = name == "registration-in-list";

        int pti = receiveEstablishment(1, "alpha");
        uint32_t teid = establish(1, pti, "alpha", OctetString::FromHex("0a460102"), true);
        auto traffic = std::make_unique<Traffic>(upf, teid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                 sessionQfi(1, true), 15000);
        traffic->uplink("before-registration-idle");
        traffic->downlink("before-registration-idle");

        n2.releaseContext();
        std::cout << "NR-REGISTRATION-IDLE-READY scenario=" << name << std::endl;

        if (!periodic)
            std::cout << "NR-REGISTRATION-CHANGE-TAI tac=2" << std::endl;

        if (inList)
        {
            require(!n2.waitForInitial(3000), "in-list TAI change triggered an unnecessary access");
            std::cout << "NR-REGISTRATION-IN-LIST-NO-UPDATE" << std::endl;
        }
        else
        {
            answerRegistrationUpdate(name, 1);
            n2.releaseContext();
            std::cout << "NR-REGISTRATION-CLEANUP" << std::endl;
        }

        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q',
                "registration update cleanup acknowledgement missing");
    }

    void modifyRate(char operation)
    {
        if (operation == 'L' || operation == 'H')
            n2.modifyUeRate(operation == 'L' ? 64000 : 256000);
        else if (operation == 'I')
        {
            n2.sendSessionModify(1, 0, false, 0, {}, true, 128000);
            n2.receiveSessionModify(1, 0, true);
        }
        else
        {
            const uint64_t rate = operation == 'S' ? 192000 : 64000;
            nas::PduSessionModificationCommand command;
            command.pduSessionId = 1;
            command.pti = 0;
            const octet2 units{static_cast<uint16_t>(rate / 1000)};
            command.sessionAmbr.emplace(nas::EUnitForSessionAmbr::MULT_1Kbps, units,
                                        nas::EUnitForSessionAmbr::MULT_1Kbps, units);
            n2.sendSessionModify(1, 0, false, 0, wrapSm(command), false, rate);
            n2.receiveSessionModify(1, 0, false);
            auto transport = protectedUplink<nas::UlNasTransport>();
            auto complete = expectNas<nas::PduSessionModificationComplete>(transport->payloadContainer.data);
            require(complete->pduSessionId == 1 && complete->pti == 0, "NAS AMBR outcome identifies wrong session");
        }
        std::cout << (operation == 'I' ? "NR-QOS-REJECTED " : "NR-QOS-MODIFIED ") << operation << std::endl;
    }

    void modifyFlow(char operation, bool dual)
    {
        const int qfi = operation == 'b' || operation == 't' || operation == 'c' ? 18 : 17;
        nas::PduSessionModificationCommand command;
        command.pduSessionId = 1;
        command.pti = 0;
        auto wire = OctetString::FromHex("02000140");
        if (operation != 'd')
        {
            // TS 24.501 §9.11.4.13 vectors. QRI 2, precedence 10, IPv4/IPv6
            // destination, UDP protocol and the independent remote port 42009.
            auto filters = OctetString::FromHex("210e100a460109ffffffff301150a419");
            if (operation == 'm')
                filters.data()[6] = 10;
            if (dual)
            {
                auto v6 = OctetString::FromHex("22172120010db804000001000000000000000980301150a419");
                if (operation == 'm')
                    v6.data()[18] = 10;
                filters.append(v6);
            }
            if (operation == 'b')
                filters.data()[2] = 0xfe;
            wire = OctetString::FromOctet(static_cast<uint8_t>(2));
            wire.appendOctet2(static_cast<uint16_t>(filters.length() + 3));
            wire.appendOctet((operation == 'm' ? 0x80 : 0x20) | (dual ? 2 : 1));
            wire.append(filters);
            wire.appendOctet(10);
            wire.appendOctet(qfi);
        }
        command.authorizedQoSRules.emplace(std::move(wire));
        const auto op = operation == 'd' ? nas::EQoSOperationCode::DELETE_EXISTING :
            operation == 'm' ? nas::EQoSOperationCode::MODIFY_EXISTING : nas::EQoSOperationCode::CREATE_NEW;
        std::vector<std::unique_ptr<nas::VQoSFlowParameter>> params;
        if (operation != 'd')
            params.push_back(std::make_unique<nas::VQoSFlowParameter>(1, OctetString::FromOctet(operation == 'm' ? 7 : 9)));
        const int count = static_cast<int>(params.size());
        command.authorizedQoSFlowDescriptions.emplace();
        command.authorizedQoSFlowDescriptions->list.emplace_back(qfi, op, count, count != 0, std::move(params));

        if (operation == 'x' || operation == 'u' || operation == 'g')
        {
            // Valid opaque non-empty NAS placeholder stays at the gNB.
            const auto rejected = operation == 'u' ? 15 : 1;
            n2.sendSessionModify(rejected, qfi, false, operation == 'g' ? 1 : 9, OctetString::FromHex("7e02"), operation == 'x');
            n2.receiveSessionModify(rejected, 0, true);
            std::cout << "NR-QOS-REJECTED " << operation << std::endl;
            return;
        }
        if (operation == 'p')
        {
            command.pti = 1;
            n2.downlink(wrapSm(command));
            auto transport = protectedUplink<nas::UlNasTransport>();
            auto status = expectNas<nas::FiveGSmStatus>(transport->payloadContainer.data);
            require(status->pduSessionId == 1 && status->pti == 1 && status->smCause.value == nas::ESmCause::PTI_MISMATCH,
                    "NAS accepted an uncorrelated non-zero modification PTI");
            std::cout << "NR-QOS-REJECTED p" << std::endl;
            return;
        }
        n2.sendSessionModify(1, qfi, operation == 'd', operation == 'm' ? 7 : 9, wrapSm(command));
        if (operation == 'c')
        {
            const auto deadline = std::chrono::steady_clock::now() + 1s;
            while (!std::filesystem::exists("qos-transaction.observed"))
            {
                require(std::chrono::steady_clock::now() < deadline, "pending modification was not observed");
                std::this_thread::sleep_for(5ms);
            }
            nas::PduSessionReleaseCommand release;
            release.pduSessionId = 1;
            release.pti = 0;
            release.smCause.value = nas::ESmCause::REGULAR_DEACTIVATION;
            n2.sendSessionRelease(1, wrapSm(release));
        }
        const bool failure = operation == 'b' || operation == 'c' || operation == 't';
        n2.receiveSessionModify(1, operation == 'd' ? 0 : qfi, failure);
        auto transport = protectedUplink<nas::UlNasTransport>();
        if (operation == 'b')
        {
            auto reject = expectNas<nas::PduSessionModificationCommandReject>(transport->payloadContainer.data);
            require(reject->pduSessionId == 1 && reject->pti == 0, "NAS modification rejection PSI/PTI differs");
            std::cout << "NR-QOS-REJECTED " << operation << std::endl;
        }
        else
        {
            auto complete = expectNas<nas::PduSessionModificationComplete>(transport->payloadContainer.data);
            require(complete->pduSessionId == 1 && complete->pti == 0, "NAS modification completion PSI/PTI differs");
            if (operation == 'c')
            {
                auto release = protectedUplink<nas::UlNasTransport>();
                auto done = expectNas<nas::PduSessionReleaseComplete>(release->payloadContainer.data);
                require(done->pduSessionId == 1, "release while pending acknowledged the wrong session");
                n2.receiveSessionRelease(1);
            }
            std::cout << (failure ? "NR-QOS-REJECTED " : "NR-QOS-MODIFIED ") << operation << std::endl;
        }
    }

    void release(int psi, bool full, bool rateBeforeRelease = false)
    {
        nas::PduSessionReleaseCommand command;
        command.pduSessionId = psi;
        command.pti = 0;
        command.smCause.value = nas::ESmCause::REGULAR_DEACTIVATION;
        auto protectedCommand = wrapSm(command);
        if (rateBeforeRelease)
            n2.sendSessionModify(psi, 0, false, 0, {}, false, 128000);
        if (full)
            n2.sendSessionRelease(psi, protectedCommand);
        else
        {
            n2.sendSessionRelease(psi);
            n2.receiveSessionRelease(psi);
            n2.downlink(protectedCommand);
        }
        if (rateBeforeRelease)
        {
            n2.receiveSessionModify(psi, 0, false);
            std::cout << "NR-RATE-MODIFIED-BEFORE-RELEASE psi=" << psi << std::endl;
        }
        auto transport = protectedUplink<nas::UlNasTransport>();
        auto response = expectNas<nas::PduSessionReleaseComplete>(transport->payloadContainer.data);
        require(transport->payloadContainerType.payloadContainerType == nas::EPayloadContainerType::N1_SM_INFORMATION &&
                    response->pduSessionId == psi, "NAS release response PSI mismatch");
        if (full)
            n2.receiveSessionRelease(psi);
        std::cout << "NR-SESSION-RELEASE psi=" << psi << std::endl;
    }
};

void waitForFixtureEvent(const char *name)
{
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (!std::filesystem::exists(name))
    {
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error(std::string("missing DRB fixture event: ") + name);
        std::this_thread::sleep_for(5ms);
    }
}

} // namespace nr_fixture

namespace nr_fixture
{
void runReleaseScenario(N2 &n2, const std::string &kind)
{
    n2.drainPending(500);
    const uint32_t ran = n2.ranIdValue();
    const uint64_t amf = N2::fixtureAmfId();
    const uint16_t stream = n2.ueStreamValue();

    n2.sendReleaseCommandFor(ran, amf, stream); // first release command
    if (kind == "duplicate")
        n2.sendReleaseCommandFor(ran, amf, stream); // duplicate while pending: must be ignored (single cleanup)
    n2.expectReleaseComplete(); // exactly one Release Complete
    if (kind == "duplicate")
    {
        n2.sendReleaseCommandFor(ran, amf, stream); // after completion: UE gone, must not resurrect
        n2.expectErrorIndication();
        std::cout << "NR-RELEASE-DUPLICATE-SINGLE-CLEANUP" << std::endl;
        std::cout << "NR-RELEASE-DUPLICATE-COMPLETE" << std::endl;
    }
    else if (kind == "legacy")
    {
        std::cout << "NR-RELEASE-LEGACY-COMPLETE" << std::endl;
    }
    else if (kind == "sequential-a")
    {
        std::cout << "NR-SEQ-A-RELEASED" << std::endl;
    }
    else if (kind == "sequential-b")
    {
        std::cout << "NR-SEQ-B-RELEASED" << std::endl;
    }
    else
    {
        std::cout << "NR-RELEASE-" << kind << "-COMPLETE" << std::endl;
    }
}

int runMultiAmfIsolation()
{
    Socket listenerA{socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_SCTP)};
    Socket listenerB{socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_SCTP)};
    sctp_event_subscribe events{};
    events.sctp_data_io_event = 1;
    for (int fd : {static_cast<int>(listenerA), static_cast<int>(listenerB)})
        require(setsockopt(fd, IPPROTO_SCTP, SCTP_EVENTS, &events, sizeof(events)) == 0,
                "SCTP data events unavailable");
    bindSocket(listenerA, endpoint("127.0.0.3", 38412));
    bindSocket(listenerB, endpoint("127.0.0.3", 38413));
    require(listen(listenerA, 1) == 0 && listen(listenerB, 1) == 0, "SCTP listen failed");
    Socket upf{socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    if (!ipFixture())
        bindSocket(upf, endpoint("127.0.0.3", 2152));
    std::cout << "NR-CORE-PEER-READY" << std::endl;

    require(readable(listenerA, 10000) && readable(listenerB, 10000), "no gNB SCTP association(s)");
    Socket assocA{accept(listenerA, nullptr, nullptr)};
    Socket assocB{accept(listenerB, nullptr, nullptr)};
    N2 n2A(assocA);
    N2 n2B(assocB);
    n2A.setup();
    n2B.setup();

    // The gNB selects an AMF per UE; discover which association carries it by probing both for the Initial UE Message.
    N2 *ueSide = nullptr;
    N2 *other = nullptr;
    for (int i = 0; i < 300 && ueSide == nullptr; ++i)
    {
        if (n2A.dataReady(100))
        {
            ueSide = &n2A;
            other = &n2B;
        }
        else if (n2B.dataReady(100))
        {
            ueSide = &n2B;
            other = &n2A;
        }
    }
    require(ueSide != nullptr, "no Initial UE Message arrived on either AMF association");

    NasPeer nas(*ueSide);
    require(nas.registerUe(""), "multi-AMF registration failed");
    std::cout << "NR-MULTI-AMF-REGISTERED" << std::endl;

    // The second association tries to release a UE it does not own: the gNB must refuse it, not apply it.
    other->sendReleaseCommandFor(ueSide->ranIdValue(), N2::fixtureAmfId(), 1);
    other->expectErrorIndication();
    std::cout << "NR-MULTI-AMF-WRONG-ASSOCIATION-REJECTED" << std::endl;

    // The original UE is still bound to its own association and releases normally.
    ueSide->drainPending(500);
    ueSide->releaseContext();
    std::cout << "NR-MULTI-AMF-ORIGINAL-INTACT" << std::endl;
    std::cout << "NR-MULTI-AMF-ISOLATION-COMPLETE" << std::endl;

    require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'q', "multi-AMF cleanup acknowledgement missing");
    return 0;
}
} // namespace nr_fixture

// Dedicated dual-UE baseline (explicitly enabled via RANWEAVE_NR_DUAL_UE). Reuses the existing codecs / single-UE
// NasPeer / Traffic; it does NOT touch N2::receive()/initial()/outcome() nor the default entry. Two independent UEs end
// up concurrently established on the same gNB association; each UE's RAN/AMF id, SCTP stream and UL/DL TEID are recorded
// and cross-checked. User-plane probes are TIME-SLICED (one shared-UPF reader at a time), and this run does NOT claim the
// two UEs transmit concurrently.
static int runDualUe(nr_fixture::N2 &n2, int upf, const std::string &profile)
{
    using namespace nr_fixture;
    const bool full = profile == "full";
    // --- UE-A: register, then establish psi1. Single-UE lockstep; B is not started yet so nothing interleaves. ---
    NasPeer nasA(n2);
    require(nasA.registerUe(profile, "", 0, "as-reference.key"), "dual UE-A registration failed");
    const uint32_t ranA = n2.ranIdValue();
    const uint16_t streamA = n2.ueStreamValue();
    const uint64_t amfA = n2.amfUeIdValue();
    const uint32_t ulTeidA = 0x12340001u;
    const int ptiA = nasA.receiveEstablishment(1, "alpha");
    const uint32_t dlTeidA = nasA.establish(1, ptiA, "alpha", OctetString::FromHex("0a460102"), full, {}, 1, ulTeidA);
    std::cout << "NR-DUAL-UE-A-READY ran=" << ranA << " amf=" << amfA << " stream=" << streamA
              << " ul-teid=" << ulTeidA << " dl-teid=" << dlTeidA << std::endl;
    const char *modeEnv = std::getenv("RANWEAVE_NR_DUAL_MODE");
    const std::string mode = modeEnv ? modeEnv : "baseline";
    if (mode == "amf-config-update-control")
    {
        // No-update control: same dual-UE environment as the positive, but no AMF Configuration Update request or
        // response is sent. A keeps its original protected bearer before and after a fresh ordinary B registration,
        // PDU session, DRB and protected UL/DL on the same N2 association / single NG Setup.
        const int qfi = sessionQfi(1, full);
        const std::string endpoints = n2.transportEndpoints();
        Traffic ta(upf, dlTeidA, ulTeidA, 1, "10.70.1.2", "10.70.1.9", qfi);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        const std::string aResourceBefore = n2.activeResourceOf(amfA);
        const std::string digestBefore = n2.resourceTableDigest();
        require(aResourceBefore != "absent" && n2.activeResourceCount() == 1 && !n2.hasActiveResource(302),
                "pre-control synthetic AMF table must contain only active UE A");
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        std::cout << "NR-DUAL-CONFIG-CONTROL-PRE-READY A=" << aResourceBefore << " B=absent hasB=0 "
                  << digestBefore << " " << endpoints << std::endl;
        require(readable(STDIN_FILENO, 60000) && std::cin.get() == '0', "config control pre handshake missing");

        n2.setAmfUeId(302);
        NasPeer nasB(n2);
        require(nasB.registerUe(profile, "imsi-999700000070002", 0x11223345u, "as-reference-ue2.key"),
                "config control UE-B registration failed");
        const uint32_t ranB = n2.ranIdValue();
        const uint16_t streamB = n2.ueStreamValue();
        const uint64_t amfB = n2.amfUeIdValue();
        const uint32_t ulTeidB = 0x12340101u;
        const int ptiB = nasB.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidB =
            nasB.establish(1, ptiB, "alpha", OctetString::FromHex("0a470102"), full, {}, 1, ulTeidB);
        require(ranA != ranB, "config control A/B share one RAN-UE-NGAP-ID");
        require(amfA != amfB, "config control A/B share one AMF-UE-NGAP-ID");
        require(dlTeidA != dlTeidB, "config control A/B share one DL TEID");
        std::cout << "NR-DUAL-UE-B-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
                  << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << std::endl;
        std::cout << "NR-DUAL-CONFIG-CONTROL-B-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
                  << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << " fresh-lifecycle=1" << std::endl;
        Traffic tb(upf, dlTeidB, ulTeidB, 1, "10.71.1.2", "10.71.1.9", qfi);
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        tb.uplink("b-post-ul");
        tb.downlink("b-post-dl");
        ta.uplink("a-post-ul");
        ta.downlink("a-post-dl");
        const std::string aResourceAfter = n2.activeResourceOf(amfA);
        const std::string digestAfter = n2.resourceTableDigest();
        require(aResourceAfter == aResourceBefore && n2.activeResourceCount() == 2 &&
                n2.hasActiveResource(amfA) && n2.hasActiveResource(amfB),
                "config control did not keep A's exact resource and add fresh B");
        std::cout << "NR-DUAL-CONFIG-CONTROL-PEER-RESOURCES A=" << aResourceAfter
                  << " B=fresh count=2 " << digestAfter << std::endl;
        std::cout << "NR-DUAL-CONFIG-CONTROL-COMPLETE ranA=" << ranA << " amfA=" << amfA
                  << " streamA=" << streamA << " ulTeidA=" << ulTeidA << " dlTeidA=" << dlTeidA
                  << " ranB=" << ranB << " amfB=" << amfB << " streamB=" << streamB
                  << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB << " A=" << aResourceAfter
                  << " " << digestAfter << " " << endpoints << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q',
                "config control cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "amf-config-update")
    {
        // AMF Configuration Update positive: the synthetic AMF sends independently Pycrate-encoded normal metadata
        // updates and an unsupported TNL-bearing update on this same accepted NG-C/SCTP association / non-UE stream 0.
        // A stays on its original bearer across pre/mid/post protected probes; after both actual ACK(s) and the
        // explicit Failure + harness production readback, B performs a fresh ordinary registration/PDU/DRB.
        const int qfi = sessionQfi(1, full);
        const std::string endpoints = n2.transportEndpoints();
        Traffic ta(upf, dlTeidA, ulTeidA, 1, "10.70.1.2", "10.70.1.9", qfi);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        const std::string aResourceBefore = n2.activeResourceOf(amfA);
        const std::string digestBefore = n2.resourceTableDigest();
        require(aResourceBefore != "absent" && n2.activeResourceCount() == 1 && !n2.hasActiveResource(302),
                "pre-config synthetic AMF table must contain only active UE A");
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        std::cout << "NR-DUAL-CONFIG-PRE-READY A=" << aResourceBefore << " B=absent hasB=0 " << digestBefore
                  << " " << endpoints << std::endl;
        require(readable(STDIN_FILENO, 60000) && std::cin.get() == '0', "config pre handshake missing");

        auto exchange = [&](const char *phase, const char *envName, bool expectSuccess) {
            const char *hex = std::getenv(envName);
            require(hex && *hex, "missing config fixture hex env");
            const std::string reqHex = n2.sendRawCaptured(hex, 0);
            uint16_t stream = 0;
            std::string respHex;
            uint8_t category = 0;
            auto pdu = n2.receiveConfigOutcome(stream, respHex, category);
            require(stream == 0, "AMF Configuration Update outcome arrived on non-zero SCTP stream");
            if (expectSuccess)
            {
                require(category == 0x20 && pdu->present == ASN_NGAP_NGAP_PDU_PR_successfulOutcome &&
                            pdu->choice.successfulOutcome->procedureCode ==
                                ASN_NGAP_ProcedureCode_id_AMFConfigurationUpdate &&
                            pdu->choice.successfulOutcome->value.present ==
                                ASN_NGAP_SuccessfulOutcome__value_PR_AMFConfigurationUpdateAcknowledge,
                        "expected a successfulOutcome AMFConfigurationUpdateAcknowledge");
                const auto &ack =
                    pdu->choice.successfulOutcome->value.choice.AMFConfigurationUpdateAcknowledge;
                require(ack.protocolIEs.list.count == 0,
                        "metadata-only ACK must omit both TNL result-list IEs and carry no other IE");
            }
            else
            {
                require(category == 0x40 && pdu->present == ASN_NGAP_NGAP_PDU_PR_unsuccessfulOutcome &&
                            pdu->choice.unsuccessfulOutcome->procedureCode ==
                                ASN_NGAP_ProcedureCode_id_AMFConfigurationUpdate &&
                            pdu->choice.unsuccessfulOutcome->value.present ==
                                ASN_NGAP_UnsuccessfulOutcome__value_PR_AMFConfigurationUpdateFailure,
                        "expected an unsuccessfulOutcome AMFConfigurationUpdateFailure");
                const auto &failure =
                    pdu->choice.unsuccessfulOutcome->value.choice.AMFConfigurationUpdateFailure;
                const auto *cause = asn::ngap::GetProtocolIe(&failure, ASN_NGAP_ProtocolIE_ID_id_Cause);
                require(failure.protocolIEs.list.count == 1 && cause &&
                            cause->Cause.present == ASN_NGAP_Cause_PR_transport &&
                            cause->Cause.choice.transport == ASN_NGAP_CauseTransport_unspecified,
                        "TNL-bearing configuration Failure must carry only Cause transport/unspecified");
            }
            std::cout << "NR-DUAL-CONFIG-RESULT phase=" << phase << " req=" << reqHex << " resp=" << respHex
                      << " outcome=" << (expectSuccess ? "success" : "failure")
                      << " procedure=0 stream=0 amf=" << N2::fixtureAmfId() << " " << endpoints << std::endl;
        };

        auto probe = [&](const char *phase, const char *ulPayload, const char *dlPayload) {
            ta.uplink(ulPayload);
            ta.downlink(dlPayload);
            require(n2.activeResourceOf(amfA) == aResourceBefore && n2.activeResourceCount() == 1 &&
                        n2.resourceTableDigest() == digestBefore,
                    "configuration episode changed synthetic AMF resource table for A");
            require(!n2.inboundPending(50), "unexpected inbound NGAP message between configuration exchanges");
            std::cout << "NR-DUAL-CONFIG-A-PROBE phase=" << phase << " " << digestBefore << " A="
                      << aResourceBefore << " count=1 B=absent hasB=0 inboundPending=0 " << endpoints
                      << std::endl;
        };

        exchange("full", "RANWEAVE_NR_CONFIG_UPDATE_FULL_HEX", true);
        probe("after-update1", "a-mid1-ul", "a-mid1-dl");
        std::cout << "NR-DUAL-CONFIG-AFTER-FULL A=" << aResourceBefore << " " << digestBefore << " " << endpoints
                  << std::endl;
        require(readable(STDIN_FILENO, 60000) && std::cin.get() == '1', "config readback-1 handshake missing");

        exchange("capacity", "RANWEAVE_NR_CONFIG_UPDATE_CAPACITY_HEX", true);
        probe("after-update2", "a-mid2-ul", "a-mid2-dl");
        std::cout << "NR-DUAL-CONFIG-AFTER-CAPACITY A=" << aResourceBefore << " " << digestBefore << " " << endpoints
                  << std::endl;
        require(readable(STDIN_FILENO, 60000) && std::cin.get() == '2', "config readback-2 handshake missing");

        exchange("tnl_failure", "RANWEAVE_NR_CONFIG_UPDATE_TNL_HEX", false);
        probe("after-failure", "a-mid3-ul", "a-mid3-dl");
        std::cout << "NR-DUAL-CONFIG-READY-FOR-B A=" << aResourceBefore << " " << digestBefore << " " << endpoints
                  << std::endl;
        require(readable(STDIN_FILENO, 60000) && std::cin.get() == 'b', "config B start not requested");

        n2.setAmfUeId(302);
        NasPeer nasB(n2);
        require(nasB.registerUe(profile, "imsi-999700000070002", 0x11223345u, "as-reference-ue2.key"),
                "config update post-update UE-B registration failed");
        const uint32_t ranB = n2.ranIdValue();
        const uint16_t streamB = n2.ueStreamValue();
        const uint64_t amfB = n2.amfUeIdValue();
        const uint32_t ulTeidB = 0x12340101u;
        const int ptiB = nasB.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidB = nasB.establish(1, ptiB, "alpha", OctetString::FromHex("0a470102"), full, {}, 1,
                                                ulTeidB);
        require(ranB != ranA && amfB == 302 && amfB != amfA && dlTeidB != dlTeidA,
                "config update B did not get a fresh accepted lifecycle/resource");
        require(n2.activeResourceCount() == 2 && n2.activeResourceOf(amfA) == aResourceBefore &&
                    n2.hasActiveResource(amfB),
                "config update B did not preserve A and add fresh B in the synthetic AMF table");
        std::cout << "NR-DUAL-UE-B-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
                  << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << std::endl;
        std::cout << "NR-DUAL-CONFIG-B-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
                  << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << " fresh-lifecycle=1" << std::endl;
        Traffic tb(upf, dlTeidB, ulTeidB, 1, "10.71.1.2", "10.71.1.9", qfi);
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        ta.uplink("a-post-ul");
        ta.downlink("a-post-dl");
        tb.uplink("b-post-ul");
        tb.downlink("b-post-dl");
        require(n2.activeResourceOf(amfA) == aResourceBefore && n2.activeResourceCount() == 2 &&
                    n2.hasActiveResource(amfB),
                "post-config synthetic AMF table lost A's original resource or lacks B");
        const std::string digestAfter = n2.resourceTableDigest();
        std::cout << "NR-DUAL-CONFIG-COMPLETE ranA=" << ranA << " amfA=" << amfA << " streamA=" << streamA
                  << " ulTeidA=" << ulTeidA << " dlTeidA=" << dlTeidA << " ranB=" << ranB << " amfB=" << amfB
                  << " streamB=" << streamB << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB
                  << " A=" << aResourceBefore << " " << digestAfter << " " << endpoints
                  << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "config update cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "overload-start-stop")
    {
        // AMF Overload Start/Stop positive: A is already registered/serving; the synthetic AMF sends a real AMF-wide
        // OverloadStart(reject_rrc_cr_signalling) on this same SCTP association/non-UE stream 0 after A pre-service.
        // The harness waits for the production gNB RRC policy-active log, then starts real UE B for its first ordinary
        // registration attempt. B is lawfully rejected at RRC before RRCSetupComplete/InitialUEMessage, so the peer
        // holds only A's resource in its table while the harness observes B's real T302/T3511 wait. The harness sends
        // 'p' to request A-during protected probes (while B is rejected) and 's' only after T302 expiry to request the
        // real OverloadStop; after Stop, B's lawful T3511 retry reaches InitialUEMessage and is registered here as a
        // fresh first accepted lifecycle. A's process/context/TEIDs/key stay unchanged throughout.
        const int qfi = sessionQfi(1, full);
        const std::string endpoints = n2.transportEndpoints();
        Traffic ta(upf, dlTeidA, ulTeidA, 1, "10.70.1.2", "10.70.1.9", qfi);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        const std::string aResourceBefore = n2.activeResourceOf(amfA);
        require(aResourceBefore != "absent" && n2.activeResourceCount() == 1 && !n2.hasActiveResource(302),
                "pre-Start synthetic AMF table must contain only active UE A");
        const std::string digestBefore = n2.resourceTableDigest();
        std::cout << "NR-DUAL-OVERLOAD-PEER-RESOURCES phase=before " << digestBefore << " A=" << aResourceBefore
                  << " B=absent hasB=0 " << endpoints << std::endl;
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        const std::string startHex = n2.sendOverloadStart(ASN_NGAP_OverloadAction_reject_rrc_cr_signalling);
        std::cout << "NR-DUAL-OVERLOAD-START-SENT hex=" << startHex << " stream=0 amf=" << N2::fixtureAmfId()
                  << " action=reject_rrc_cr_signalling " << endpoints << " pre=a-pre-ul,a-pre-dl" << std::endl;
        // Causal handshake: harness requests A-during only after it observed B's real RRC reject + T302 arm.
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'p', "overload A-during probe not requested");
        ta.uplink("a-during-ul");
        ta.downlink("a-during-dl");
        const std::string aResourceDuring = n2.activeResourceOf(amfA);
        const std::string digestDuring = n2.resourceTableDigest();
        const bool unexpectedInbound = n2.inboundPending(50);
        require(!unexpectedInbound,
                "unexpected inbound NGAP message (possible ACK/InitialUEMessage) during B's rejected attempt");
        require(aResourceDuring == aResourceBefore && digestDuring == digestBefore && n2.activeResourceCount() == 1 &&
                    !n2.hasActiveResource(302),
                "synthetic AMF resource table changed during B's rejected attempt");
        std::cout << "NR-DUAL-OVERLOAD-A-DURING-READY " << digestDuring << " A=" << aResourceDuring
                  << " B=absent hasB=0 inboundPending=0 " << endpoints << std::endl;
        // Causal handshake: harness sends 's' only after real UE B T302 expiry and confirmed no forced retry.
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 's', "overload Stop not requested");
        const std::string stopHex = n2.sendOverloadStop();
        std::cout << "NR-DUAL-OVERLOAD-STOP-SENT hex=" << stopHex << " stream=0 amf=" << N2::fixtureAmfId()
                  << " " << endpoints << std::endl;
        // Production gNB is now open again; B's real T3511 expiry issues the next ordinary RRCSetupRequest. Only this
        // fresh accepted lifecycle reaches InitialUEMessage and is registered in the synthetic AMF resource table.
        n2.setAmfUeId(302);
        NasPeer nasB(n2);
        require(nasB.registerUe(profile, "imsi-999700000070002", 0x11223345u, "as-reference-ue2.key"),
                "overload recovery UE-B registration failed");
        const uint32_t ranB = n2.ranIdValue();
        const uint16_t streamB = n2.ueStreamValue();
        const uint64_t amfB = n2.amfUeIdValue();
        const uint32_t ulTeidB = 0x12340101u;
        const int ptiB = nasB.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidB = nasB.establish(1, ptiB, "alpha", OctetString::FromHex("0a470102"), full, {}, 1,
                                                ulTeidB);
        require(ranB != ranA && amfB == 302 && amfB != amfA && dlTeidB != dlTeidA,
                "overload recovery B did not get a fresh accepted lifecycle/resource");
        require(n2.activeResourceCount() == 2 && n2.activeResourceOf(amfA) == aResourceBefore &&
                    n2.hasActiveResource(amfB),
                "overload recovery did not preserve A and add B in the synthetic AMF resource table");
        std::cout << "NR-DUAL-UE-B-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
                  << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << std::endl;
        std::cout << "NR-DUAL-OVERLOAD-B-RECOVERY-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
                  << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << " fresh-lifecycle=1" << std::endl;
        Traffic tb(upf, dlTeidB, ulTeidB, 1, "10.71.1.2", "10.71.1.9", qfi);
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        ta.uplink("a-post-ul");
        ta.downlink("a-post-dl");
        tb.uplink("b-post-ul");
        tb.downlink("b-post-dl");
        const std::string digestAfter = n2.resourceTableDigest();
        require(n2.activeResourceOf(amfA) == aResourceBefore && n2.activeResourceCount() == 2,
                "post-recovery synthetic AMF table lost A's original resource or lacks B");
        std::cout << "NR-DUAL-OVERLOAD-COMPLETE ranA=" << ranA << " amfA=" << amfA << " streamA=" << streamA
                  << " ulTeidA=" << ulTeidA << " dlTeidA=" << dlTeidA << " ranB=" << ranB << " amfB=" << amfB
                  << " streamB=" << streamB << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB
                  << " A=" << aResourceBefore << " " << digestAfter << " " << endpoints
                  << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    // --- UE-B: same simulated AMF, but a DISTINCT AMF-UE-NGAP-ID so release attribution never relies on RAN id/stream. ---
    n2.setAmfUeId(302);
    NasPeer nasB(n2);
    require(nasB.registerUe(profile, "imsi-999700000070002", 0x11223345u, "as-reference-ue2.key"),
            "dual UE-B registration failed");
    const uint32_t ranB = n2.ranIdValue();
    const uint16_t streamB = n2.ueStreamValue();
    const uint64_t amfB = n2.amfUeIdValue();
    const uint32_t ulTeidB = 0x12340101u;
    const int ptiB = nasB.receiveEstablishment(1, "alpha");
    const uint32_t dlTeidB = nasB.establish(1, ptiB, "alpha", OctetString::FromHex("0a470102"), full, {}, 1, ulTeidB);
    require(ranA != ranB, "dual UEs share one RAN-UE-NGAP-ID (not distinct UEs)");
    require(amfA != amfB, "dual UEs share one AMF-UE-NGAP-ID (release attribution ambiguous)");
    require(dlTeidA != dlTeidB, "dual UEs share one DL TEID (attribution impossible; not assuming it differs)");
    std::cout << "NR-DUAL-UE-B-READY ran=" << ranB << " amf=" << amfB << " stream=" << streamB
              << " ul-teid=" << ulTeidB << " dl-teid=" << dlTeidB << std::endl;
    // --- User plane: TIME-SLICED per UE on the shared UPF socket (a single reader at any instant). ---
    Traffic ta(upf, dlTeidA, ulTeidA, 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
    Traffic tb(upf, dlTeidB, ulTeidB, 1, "10.71.1.2", "10.71.1.9", sessionQfi(1, full));
    if (mode == "baseline")
    {
        ta.uplink("dual-a-ul");
        ta.downlink("dual-a-dl");
        tb.uplink("dual-b-ul");
        tb.downlink("dual-b-dl");
        std::cout << "NR-DUAL-UE-BASELINE-COMPLETE ranA=" << ranA << " ranB=" << ranB << " amfA=" << amfA
                  << " amfB=" << amfB << " streamA=" << streamA << " streamB=" << streamB << " ulTeidA=" << ulTeidA
                  << " ulTeidB=" << ulTeidB << " dlTeidA=" << dlTeidA << " dlTeidB=" << dlTeidB
                  << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "full-reset")
    {
        // Full (nG-Interface/reset-all) NG Reset: both A and B pre protected bidirectional, then both old contexts are
        // reset (implicit full target set), both re-access with fresh security/context, both post protected bidirectional.
        // Same gNB/AMF/SCTP/NG Setup is kept; no reconnect.
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        tb.uplink("b-pre-ul");
        tb.downlink("b-pre-dl");
        n2.sendNgResetFull();
        std::cout << "NR-DUAL-FULL-RESET-SENT ranA=" << ranA << " ranB=" << ranB << std::endl;
        n2.expectNgResetAcknowledgeFull();
        std::cout << "NR-DUAL-FULL-RESET-ACK-CONFIRMED" << std::endl;
        // Re-access A first (harness restarts UE-A on this marker), then B (next marker) - sequential to keep the shared
        // N2/InitialUEMessage order deterministic.
        std::cout << "NR-DUAL-A-RESTART-READY" << std::endl;
        n2.setAmfUeId(301);
        NasPeer nasA2(n2);
        require(nasA2.registerUe(profile, "", 0, "as-reference.key", "9f1e2d3c4b5a69788796a5b4c3d2e1f0"),
                "dual UE-A re-access registration failed");
        const uint32_t ranA2 = n2.ranIdValue();
        const uint64_t amfA2 = n2.amfUeIdValue();
        const uint32_t ulTeidA2 = 0x12340002u;
        const int ptiA2 = nasA2.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidA2 =
            nasA2.establish(1, ptiA2, "alpha", OctetString::FromHex("0a460102"), full, {}, 1, ulTeidA2);
        std::cout << "NR-DUAL-A-REACCESS-READY ran=" << ranA2 << " amf=" << amfA2 << " ul-teid=" << ulTeidA2
                  << " dl-teid=" << dlTeidA2 << std::endl;
        std::cout << "NR-DUAL-B-RESTART-READY" << std::endl;
        n2.setAmfUeId(302);
        NasPeer nasB2(n2);
        require(nasB2.registerUe(profile, "imsi-999700000070002", 0x11223345u, "as-reference-ue2.key",
                                 "a1b2c3d4e5f60718293a4b5c6d7e8f90"),
                "dual UE-B re-access registration failed");
        const uint32_t ranB2 = n2.ranIdValue();
        const uint64_t amfB2 = n2.amfUeIdValue();
        const uint32_t ulTeidB2 = 0x12340202u;
        const int ptiB2 = nasB2.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidB2 =
            nasB2.establish(1, ptiB2, "alpha", OctetString::FromHex("0a470102"), full, {}, 1, ulTeidB2);
        std::cout << "NR-DUAL-B-REACCESS-READY ran=" << ranB2 << " amf=" << amfB2 << " ul-teid=" << ulTeidB2
                  << " dl-teid=" << dlTeidB2 << std::endl;
        Traffic ta2(upf, dlTeidA2, ulTeidA2, 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
        Traffic tb2(upf, dlTeidB2, ulTeidB2, 1, "10.71.1.2", "10.71.1.9", sessionQfi(1, full));
        ta2.uplink("a-post-ul");
        ta2.downlink("a-post-dl");
        tb2.uplink("b-post-ul");
        tb2.downlink("b-post-dl");
        std::cout << "NR-DUAL-UE-FULL-RESET-COMPLETE ranA=" << ranA << " ranA2=" << ranA2 << " ranB=" << ranB
                  << " ranB2=" << ranB2 << " amfA=" << amfA << " amfA2=" << amfA2 << " amfB=" << amfB
                  << " amfB2=" << amfB2 << " ulTeidA2=" << ulTeidA2 << " dlTeidA2=" << dlTeidA2
                  << " ulTeidB2=" << ulTeidB2 << " dlTeidB2=" << dlTeidB2 << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "gnb-partial-reset")
    {
        // gNB-INITIATED Partial NG Reset, selected UE A only: the production local management entry (nr-cli, driven by
        // the harness) makes the gNB's own NGAP task emit a legal Cause + partOfNG-Interface NG RESET on this
        // association. The synthetic AMF receives it, validates the ordered list names exactly A, actually removes A's
        // NG connection/session from its resource table (B's original mapping stays untouched), probes B during the
        // reset window, and only then answers a standard ordered-list Partial NG Reset Acknowledge. The harness restarts
        // UE A only; B stays on its original process/bearer/teids.
        const int qfi = sessionQfi(1, full);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        tb.uplink("b-pre-ul");
        tb.downlink("b-pre-dl");
        std::cout << "NR-DUAL-GNB-PARTIAL-PRE-READY ranA=" << ranA << " amfA=" << amfA << " ranB=" << ranB
                  << " amfB=" << amfB << " streamA=" << streamA << " streamB=" << streamB << " ulTeidA=" << ulTeidA
                  << " dlTeidA=" << dlTeidA << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB << std::endl;
        const std::string aBefore = n2.activeResourceOf(amfA);
        const std::string bBefore = n2.activeResourceOf(amfB);
        require(aBefore != "absent" && n2.hasActiveResource(amfA) && n2.hasActiveResource(amfB),
                "pre-reset synthetic AMF resource table is missing UE A or UE B");
        std::vector<AmfResetItem> items;
        std::string reqHex;
        n2.receiveNgResetPartial(items, reqHex);
        require(items.size() == 1 && items[0].hasAmf && items[0].amfUeNgapId == amfA && items[0].hasRan &&
                    items[0].ranUeNgapId == ranA,
                "gNB Partial NG Reset ordered list is not exactly the selected UE-A request item");
        std::cout << "NR-DUAL-GNB-PARTIAL-RECEIVED hex=" << reqHex << " item_count=" << items.size()
                  << " ran=" << items[0].ranUeNgapId << " amf=" << items[0].amfUeNgapId << std::endl;
        const std::string receipt = n2.retireRequestedResources(items);
        const std::string aAfter = n2.activeResourceOf(amfA);
        const std::string bAfter = n2.activeResourceOf(amfB);
        require(aAfter == "absent", "synthetic AMF did not actually retire UE-A's NG resource");
        require(n2.hasActiveResource(amfB) && bAfter == bBefore,
                "synthetic AMF UE-B resource mapping changed during the Partial Reset");
        std::cout << "NR-DUAL-GNB-PARTIAL-PEER-RECEIPT " << receipt << std::endl;
        std::cout << "NR-DUAL-GNB-PARTIAL-PEER-A-RETIRED ranA=" << ranA << " amfA=" << amfA
                  << " before=" << aBefore << " after=" << aAfter << std::endl;
        std::cout << "NR-DUAL-GNB-PARTIAL-PEER-B-PRESERVED ranB=" << ranB << " amfB=" << amfB
                  << " before=" << bBefore << " after=" << bAfter << std::endl;
        // B during-reset low-burden probes: bounded try variants, never artificially extending the Reset path.
        const bool bDuringDl = tb.downlinkTry("b-during-dl");
        std::cout << "NR-DUAL-GNB-PARTIAL-B-DURING-" << (bDuringDl ? "OK" : "NOT-ESTABLISHED")
                  << " direction=dl payload=b-during-dl" << std::endl;
        const bool bDuringUl = tb.uplinkTry("b-during-ul");
        std::cout << "NR-DUAL-GNB-PARTIAL-B-DURING-" << (bDuringUl ? "OK" : "NOT-ESTABLISHED")
                  << " direction=ul payload=b-during-ul" << std::endl;
        const std::string ackHex = n2.sendNgResetAckItems(items);
        std::cout << "NR-DUAL-GNB-PARTIAL-ACK-SENT hex=" << ackHex << std::endl;
        // Harness restarts ONLY UE A here (explicit restart of the simulated UE, not seamless mobility).
        std::cout << "NR-DUAL-A-RESTART-READY" << std::endl;
        n2.setAmfUeId(301);
        NasPeer nasA2(n2);
        require(nasA2.registerUe(profile, "", 0, "as-reference.key", "9f1e2d3c4b5a69788796a5b4c3d2e1f0"),
                "dual UE-A re-access after gNB Partial Reset failed");
        const uint32_t ranA2 = n2.ranIdValue();
        const uint64_t amfA2 = n2.amfUeIdValue();
        const uint32_t ulTeidA2 = 0x12340002u;
        const int ptiA2 = nasA2.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidA2 =
            nasA2.establish(1, ptiA2, "alpha", OctetString::FromHex("0a460102"), full, {}, 1, ulTeidA2);
        std::cout << "NR-DUAL-A-REACCESS-READY ran=" << ranA2 << " amf=" << amfA2 << " ul-teid=" << ulTeidA2
                  << " dl-teid=" << dlTeidA2 << std::endl;
        Traffic ta2(upf, dlTeidA2, ulTeidA2, 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
        ta2.guard = [&n2, qfi, ulTeidA2, dlTeidA2]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA2, dlTeidA2); };
        ta2.uplink("a-post-ul");
        ta2.downlink("a-post-dl");
        tb.uplink("b-post-ul");
        tb.downlink("b-post-dl");
        std::cout << "NR-DUAL-UE-GNB-PARTIAL-RESET-COMPLETE ranA=" << ranA << " ranA2=" << ranA2 << " ranB=" << ranB
                  << " amfA=" << amfA << " amfA2=" << amfA2 << " amfB=" << amfB << " streamA=" << streamA
                  << " streamB=" << streamB << " ulTeidA=" << ulTeidA << " dlTeidA=" << dlTeidA
                  << " ulTeidA2=" << ulTeidA2 << " dlTeidA2=" << dlTeidA2 << " ulTeidB=" << ulTeidB
                  << " dlTeidB=" << dlTeidB << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "overload-no-start-control")
    {
        // No-Start/Stop control on the same single-AMF full-bearer fixture: B gains normal access (same mo-Signalling
        // RRCSetupRequest) with no overload policy/reject; both UEs stay on original processes/contexts/bearers.
        const int qfi = sessionQfi(1, full);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        const std::string beforeDigest = n2.resourceTableDigest();
        require(beforeDigest.rfind("count=2|", 0) == 0, "overload no-Start control table does not hold exactly A and B");
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        tb.uplink("b-pre-ul");
        tb.downlink("b-pre-dl");
        std::cout << "NR-DUAL-OVERLOAD-CONTROL-PRE-READY ranA=" << ranA << " amfA=" << amfA << " ranB=" << ranB
                  << " amfB=" << amfB << " streamA=" << streamA << " streamB=" << streamB << " ulTeidA=" << ulTeidA
                  << " dlTeidA=" << dlTeidA << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB << " "
                  << n2.transportEndpoints() << std::endl;
        ta.uplink("a-post-ul");
        ta.downlink("a-post-dl");
        tb.uplink("b-post-ul");
        tb.downlink("b-post-dl");
        const std::string afterDigest = n2.resourceTableDigest();
        require(beforeDigest == afterDigest, "overload no-Start control changed the unchanged resource table");
        std::cout << "NR-DUAL-OVERLOAD-CONTROL-RESOURCES-UNCHANGED before=" << beforeDigest
                  << " after=" << afterDigest << " active=" << n2.activeResourceCount() << std::endl;
        std::cout << "NR-DUAL-UE-OVERLOAD-CONTROL-COMPLETE ranA=" << ranA << " ranB=" << ranB << " amfA=" << amfA
                  << " amfB=" << amfB << " streamA=" << streamA << " streamB=" << streamB << " ulTeidA=" << ulTeidA
                  << " dlTeidA=" << dlTeidA << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB
                  << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "gnb-partial-reset-control")
    {
        // No-Reset control for the new partial fixture: both UEs stay on their original processes/contexts/bearers,
        // same association, no management command, no Reset; the synthetic AMF resource table is unchanged.
        const int qfi = sessionQfi(1, full);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        const std::string beforeDigest = n2.resourceTableDigest();
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        tb.uplink("b-pre-ul");
        tb.downlink("b-pre-dl");
        std::cout << "NR-DUAL-GNB-PARTIAL-CONTROL-PRE-READY ranA=" << ranA << " amfA=" << amfA << " ranB=" << ranB
                  << " amfB=" << amfB << " streamA=" << streamA << " streamB=" << streamB << " ulTeidA=" << ulTeidA
                  << " dlTeidA=" << dlTeidA << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB << std::endl;
        ta.uplink("a-post-ul");
        ta.downlink("a-post-dl");
        tb.uplink("b-post-ul");
        tb.downlink("b-post-dl");
        const std::string afterDigest = n2.resourceTableDigest();
        require(beforeDigest == afterDigest, "no-Reset control changed the synthetic AMF resource table");
        std::cout << "NR-DUAL-GNB-PARTIAL-CONTROL-RESOURCES-UNCHANGED before=" << beforeDigest
                  << " after=" << afterDigest << " active=" << n2.activeResourceCount() << std::endl;
        std::cout << "NR-DUAL-UE-GNB-PARTIAL-CONTROL-COMPLETE ranA=" << ranA << " ranB=" << ranB << " amfA=" << amfA
                  << " amfB=" << amfB << " streamA=" << streamA << " streamB=" << streamB << " ulTeidA=" << ulTeidA
                  << " dlTeidA=" << dlTeidA << " ulTeidB=" << ulTeidB << " dlTeidB=" << dlTeidB
                  << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "gnb-full-reset")
    {
        // gNB-INITIATED Full NG Reset: the production management entry (nr-cli, driven by the harness) makes the gNB's
        // own NGAP task emit a legal Full NG RESET on this association; the synthetic AMF here only RECEIVES it, retires
        // its own NG resources/UE NGAP IDs from the real resource table, and answers a Full NG Reset Acknowledge (no
        // list). A/B then re-access.
        const int qfi = sessionQfi(1, full);
        ta.guard = [&n2, qfi, ulTeidA, dlTeidA]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA, dlTeidA); };
        tb.guard = [&n2, qfi, ulTeidB, dlTeidB]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB, dlTeidB); };
        ta.uplink("a-pre-ul");
        ta.downlink("a-pre-dl");
        tb.uplink("b-pre-ul");
        tb.downlink("b-pre-dl");
        std::cout << "NR-DUAL-GNB-FULL-RESET-PRE-READY ranA=" << ranA << " ranB=" << ranB << std::endl;
        std::string reqHex;
        n2.receiveNgResetFull(reqHex); // real gNB-originated request, decoded + raw hex kept for independent decode
        std::cout << "NR-DUAL-GNB-FULL-RESET-RECEIVED hex=" << reqHex << std::endl;
        const std::string beforeDigest = n2.resourceTableDigest();
        const std::string receipt = n2.retireAllResources("gnb_full_reset");
        const std::string afterDigest = n2.resourceTableDigest();
        require(n2.activeResourceCount() == 0 && !n2.hasActiveResource(amfA) && !n2.hasActiveResource(amfB),
                "synthetic AMF Full Reset did not retire both UEs from the resource table");
        std::cout << "NR-DUAL-GNB-PEER-RESOURCES-RETIRED ranA=" << ranA << " amfA=" << amfA << " ranB=" << ranB
                  << " amfB=" << amfB << " before=" << beforeDigest << " after=" << afterDigest
                  << " receipt=" << receipt << std::endl;
        const std::string ackHex = n2.sendNgResetAckFull();
        std::cout << "NR-DUAL-GNB-FULL-RESET-ACK-SENT hex=" << ackHex << std::endl;
        // Re-access A then B after the harness restarts the UE processes (gated on the gNB recovery-ready marker, which
        // the gNB only logs once the peer ACK and every old target's NGAP/GTP/RRC retirement are all done).
        std::cout << "NR-DUAL-A-RESTART-READY" << std::endl;
        n2.setAmfUeId(301);
        NasPeer nasA2(n2);
        require(nasA2.registerUe(profile, "", 0, "as-reference.key", "9f1e2d3c4b5a69788796a5b4c3d2e1f0"),
                "dual UE-A re-access registration failed");
        const uint32_t ranA2 = n2.ranIdValue();
        const uint64_t amfA2 = n2.amfUeIdValue();
        const uint32_t ulTeidA2 = 0x12340002u;
        const int ptiA2 = nasA2.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidA2 =
            nasA2.establish(1, ptiA2, "alpha", OctetString::FromHex("0a460102"), full, {}, 1, ulTeidA2);
        std::cout << "NR-DUAL-A-REACCESS-READY ran=" << ranA2 << " amf=" << amfA2 << " ul-teid=" << ulTeidA2
                  << " dl-teid=" << dlTeidA2 << std::endl;
        std::cout << "NR-DUAL-B-RESTART-READY" << std::endl;
        n2.setAmfUeId(302);
        NasPeer nasB2(n2);
        require(nasB2.registerUe(profile, "imsi-999700000070002", 0x11223345u, "as-reference-ue2.key",
                                 "a1b2c3d4e5f60718293a4b5c6d7e8f90"),
                "dual UE-B re-access registration failed");
        const uint32_t ranB2 = n2.ranIdValue();
        const uint64_t amfB2 = n2.amfUeIdValue();
        const uint32_t ulTeidB2 = 0x12340202u;
        const int ptiB2 = nasB2.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidB2 =
            nasB2.establish(1, ptiB2, "alpha", OctetString::FromHex("0a470102"), full, {}, 1, ulTeidB2);
        std::cout << "NR-DUAL-B-REACCESS-READY ran=" << ranB2 << " amf=" << amfB2 << " ul-teid=" << ulTeidB2
                  << " dl-teid=" << dlTeidB2 << std::endl;
        Traffic ta2(upf, dlTeidA2, ulTeidA2, 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
        Traffic tb2(upf, dlTeidB2, ulTeidB2, 1, "10.71.1.2", "10.71.1.9", sessionQfi(1, full));
        ta2.guard = [&n2, qfi, ulTeidA2, dlTeidA2]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidA2, dlTeidA2); };
        tb2.guard = [&n2, qfi, ulTeidB2, dlTeidB2]() { n2.requireActiveSessionByTeid(1, qfi, ulTeidB2, dlTeidB2); };
        ta2.uplink("a-post-ul");
        ta2.downlink("a-post-dl");
        tb2.uplink("b-post-ul");
        tb2.downlink("b-post-dl");
        std::cout << "NR-DUAL-UE-GNB-FULL-RESET-COMPLETE ranA=" << ranA << " ranA2=" << ranA2 << " ranB=" << ranB
                  << " ranB2=" << ranB2 << " amfA=" << amfA << " amfA2=" << amfA2 << " amfB=" << amfB
                  << " amfB2=" << amfB2 << " ulTeidA2=" << ulTeidA2 << " dlTeidA2=" << dlTeidA2
                  << " ulTeidB2=" << ulTeidB2 << " dlTeidB2=" << dlTeidB2 << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    if (mode == "partial-reset")
    {
        // A targeted AMF-initiated Partial NG Reset: B's protected bearer probes straddle the A-reset boundary; the
        // same SCTP association and NG Setup are kept (no reconnect). A is reset then re-accesses as a fresh UE.
        tb.uplink("b-before-ul");
        tb.downlink("b-before-dl");
        n2.sendNgResetFor(ranA, amfA);
        std::cout << "NR-DUAL-A-RESET-SENT ran=" << ranA << " amf=" << amfA << std::endl;
        n2.expectNgResetAcknowledgeFor(ranA, amfA);
        std::cout << "NR-DUAL-A-RESET-ACK-CONFIRMED ran=" << ranA << " amf=" << amfA << std::endl;
        // A's old context is gone. The harness restarts UE-A after this marker; the peer then serves its new
        // registration.
        std::cout << "NR-DUAL-A-RESTART-READY" << std::endl;
        n2.setAmfUeId(301);
        NasPeer nasA2(n2);
        // Fresh RAND => fresh K_AMF/K_gNB; the gNB AS layer refuses reusing a previously used initial key, so a
        // re-access must derive a new key (same fixed SQN is fine for the fresh UE process).
        require(nasA2.registerUe(profile, "", 0, "as-reference.key", "9f1e2d3c4b5a69788796a5b4c3d2e1f0"),
                "dual UE-A re-access registration failed");
        const uint32_t ranA2 = n2.ranIdValue();
        const uint64_t amfA2 = n2.amfUeIdValue();
        const uint32_t ulTeidA2 = 0x12340002u;
        const int ptiA2 = nasA2.receiveEstablishment(1, "alpha");
        const uint32_t dlTeidA2 =
            nasA2.establish(1, ptiA2, "alpha", OctetString::FromHex("0a460102"), full, {}, 1, ulTeidA2);
        std::cout << "NR-DUAL-A-REACCESS-READY ran=" << ranA2 << " amf=" << amfA2 << " ul-teid=" << ulTeidA2
                  << " dl-teid=" << dlTeidA2 << std::endl;
        Traffic ta2(upf, dlTeidA2, ulTeidA2, 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
        ta2.uplink("a2-ul");
        ta2.downlink("a2-dl");
        tb.uplink("b-after-ul");
        tb.downlink("b-after-dl");
        std::cout << "NR-DUAL-UE-PARTIAL-RESET-COMPLETE ranA=" << ranA << " ranA2=" << ranA2 << " ranB=" << ranB
                  << " amfA=" << amfA << " amfA2=" << amfA2 << " amfB=" << amfB << " ulTeidB=" << ulTeidB
                  << " dlTeidB=" << dlTeidB << " ulTeidA2=" << ulTeidA2 << " dlTeidA2=" << dlTeidA2
                  << " concurrency=timesliced" << std::endl;
        require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
        return 0;
    }
    // release / control: B's UL/DL probes straddle the A-release boundary; single reader on the shared UPF socket.
    tb.uplink("b-before-ul");
    tb.downlink("b-before-dl");
    if (mode == "control")
    {
        // No-Reset control: A stays on its original bearer; prove its bidirectional traffic too.
        ta.uplink("a-before-ul");
        ta.downlink("a-before-dl");
    }
    if (mode == "release")
    {
        n2.sendReleaseCommandFor(ranA, amfA, streamA);
        std::cout << "NR-DUAL-A-RELEASE-SENT ran=" << ranA << " amf=" << amfA << " stream=" << streamA << std::endl;
        // One interleaved B probe attempt inside the (SENT -> COMPLETE-read) interval, anchored by marker order only.
        // Does NOT artificially extend the release (no gNB timing change); if the natural window already completed,
        // these remain valid B packets, not a proof of overlap with gNB release execution.
        tb.downlink("b-during-dl");
        tb.uplink("b-during-ul");
        std::cout << "NR-DUAL-DURING-PROBES-SENT" << std::endl;
        n2.bindUe(ranA, amfA, streamA);       // decode A's Complete on A's own (ran,amf,stream), never B's
        n2.expectReleaseCompleteTolerant();
        std::cout << "NR-DUAL-A-RELEASE-COMPLETE ran=" << ranA << " amf=" << amfA << " stream=" << streamA << std::endl;
    }
    // After the boundary: B keeps its ORIGINAL ulTeidB/dlTeidB and TUN 10.71.1.2 -> original bearer, no rebuild.
    tb.uplink("b-after-ul");
    tb.downlink("b-after-dl");
    if (mode == "control")
    {
        // No-Reset control: A remains on its original bearer too.
        ta.uplink("a-after-ul");
        ta.downlink("a-after-dl");
    }
    std::cout << "NR-DUAL-UE-" << (mode == "release" ? "RELEASE" : "CONTROL") << "-COMPLETE ranA=" << ranA
              << " ranB=" << ranB << " amfA=" << amfA << " amfB=" << amfB << " ulTeidB=" << ulTeidB
              << " dlTeidB=" << dlTeidB << " concurrency=timesliced" << std::endl;
    require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "dual-UE cleanup acknowledgement missing");
    return 0;
}

namespace nr_fixture
{

// Minimal NG Setup control-plane lifecycle fixture used by the single-AMF retirement/cancel acceptance. It never starts a
// UE or user plane: it only builds the real SCTP association, decodes the gNB's genuine NG Setup Request, and (for the
// recover mode) answers a retry after the gNB retires the silent attempt.
int runNgSetupLifecycle(int listener, const std::string &mode)
{
    // First association: the gNB connects and sends a genuine per-attempt NG Setup Request.
    require(readable(listener, 15000), "no initial gNB SCTP association");
    Socket association{accept(listener, nullptr, nullptr)};
    N2 n2(association);
    n2.receiveNgSetupRequest(); // fully decoded request for this attempt
    std::cout << "NG-SETUP-SILENT gen=1" << std::endl;

    if (mode == "waiting-stop")
    {
        // Kept silent while WAITING; the harness stops the gNB here. Observe the gNB tearing the association down.
        require(n2.associationClosed(30000), "gNB association did not close after stop");
        std::cout << "NG-SETUP-ASSOC-CLOSED" << std::endl;
        return 0;
    }

    // silent-recover: the gNB must retire the silent attempt on its own Setup deadline and open exactly one retry.
    require(n2.associationClosed(20000), "gNB did not retire the silent association");
    std::cout << "NG-SETUP-RETIRED gen=1" << std::endl;
    require(readable(listener, 20000), "no retry gNB SCTP association");
    Socket retry{accept(listener, nullptr, nullptr)};
    N2 n2Retry(retry);
    n2Retry.receiveNgSetupRequest(); // the retry carries a fresh, fully decoded request
    std::cout << "NG-SETUP-RETRY-DECODED gen=2" << std::endl;
    n2Retry.sendNgSetupResponse();
    std::cout << "NG-SETUP-RECOVERED gen=2" << std::endl;

    // Keep the recovered association alive until the harness acknowledges cleanup.
    require(readable(STDIN_FILENO, 30000) && std::cin.get() == 'q', "lifecycle cleanup acknowledgement missing");
    return 0;
}

} // namespace nr_fixture

int main(int argc, char **argv)
{
    using namespace nr_fixture;
    try
    {
        if (argc == 3 && std::strcmp(argv[1], "--change-rrc-configuration") == 0)
        {
            std::string hex;
            require(static_cast<bool>(std::cin >> hex) && hex.size() <= 4096, "missing RRC fixture");
            std::cout << changeDataConfig(OctetString::FromHex(hex), argv[2]).toHexString() << std::endl;
            return 0;
        }
        if (argc == 2 && std::strcmp(argv[1], "--encode-rrc-reject") == 0)
        {
            // Build the exact DL-CCCH RRCReject the production gNB emits on a barred cell, so the relay can inject a
            // valid ASN.1 message rather than a byte fixture.
            auto *pdu = asn::New<ASN_RRC_DL_CCCH_Message>();
            pdu->message.present = ASN_RRC_DL_CCCH_MessageType_PR_c1;
            pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
            pdu->message.choice.c1->present = ASN_RRC_DL_CCCH_MessageType__c1_PR_rrcReject;
            auto &reject = pdu->message.choice.c1->choice.rrcReject = asn::New<ASN_RRC_RRCReject>();
            reject->criticalExtensions.present = ASN_RRC_RRCReject__criticalExtensions_PR_rrcReject;
            reject->criticalExtensions.choice.rrcReject = asn::New<ASN_RRC_RRCReject_IEs>();
            std::cout << rrc::encode::EncodeS(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu).toHexString() << std::endl;
            asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
            return 0;
        }
        require(argc == 1, "unknown fixture arguments");
        if (std::getenv("RANWEAVE_NR_MULTI_AMF") != nullptr)
            return runMultiAmfIsolation();
        Socket listener{socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_SCTP)};
        sctp_event_subscribe events{};
        events.sctp_data_io_event = 1;
        require(setsockopt(listener, IPPROTO_SCTP, SCTP_EVENTS, &events, sizeof(events)) == 0,
                "SCTP data events unavailable");
        bindSocket(listener, endpoint("127.0.0.3", 38412));
        require(listen(listener, 1) == 0, "SCTP listen failed");
        Socket upf{socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
        if (!ipFixture())
            bindSocket(upf, endpoint("127.0.0.3", 2152));
        std::cout << "NR-CORE-PEER-READY" << std::endl;

        if (const char *lifecycle = std::getenv("RANWEAVE_NR_NGSETUP_LIFECYCLE"))
            return runNgSetupLifecycle(listener, lifecycle);

        require(readable(listener, 10000), "no gNB SCTP association");
        Socket association{accept(listener, nullptr, nullptr)};
        N2 n2(association);
        const char *profile = std::getenv("RANWEAVE_NR_FIXTURE_PROFILE");
        if (profile && std::strcmp(profile, "barred") == 0)
        {
            n2.setup(true);
            return 0;
        }
        n2.setup();
        if (!ipFixture())
        {
            const auto echo = OctetString::FromHex("320100040000000012340000");
            sendDatagram(upf, endpoint("127.0.0.2", 2152), echo.data(), echo.length());
            require(readable(upf, 3000), "N3 Echo Response deadline");
            uint8_t reply[32];
            sockaddr_in from{};
            socklen_t fromSize = sizeof(from);
            const auto echoed = recvfrom(upf, reply, sizeof(reply), 0, reinterpret_cast<sockaddr *>(&from), &fromSize);
            const auto expected = OctetString::FromHex("3202000600000000123400000e00");
            require(echoed == expected.length() && std::memcmp(reply, expected.data(), expected.length()) == 0 &&
                        from.sin_addr.s_addr == endpoint("127.0.0.2", 2152).sin_addr.s_addr && ntohs(from.sin_port) == 2152,
                    "N3 Echo Response bytes or origin differ");
            std::cout << "NR-N3-ECHO" << std::endl;
        }

        if (std::getenv("RANWEAVE_NR_DUAL_UE") != nullptr)
            return runDualUe(n2, upf, profile ? profile : "");
        NasPeer nas(n2);
        if (!nas.registerUe(profile ? profile : ""))
        {
            require(std::cin.get() == 'q', "negative security fixture did not receive cleanup acknowledgement");
            return 0;
        }

        // Sequential-context isolation: release the first real UE, then attach a second real UE in the SAME gNB process
        // and release it; the two lifecycles must stay independent (new internal id/epoch/RAN id).
        if (std::getenv("RANWEAVE_NR_SEQUENTIAL") != nullptr)
        {
            runReleaseScenario(n2, "sequential-a");
            require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'b',
                    "sequential second attach not requested");
            NasPeer second(n2);
            require(second.registerUe(profile ? profile : ""), "sequential second UE registration failed");
            runReleaseScenario(n2, "sequential-b");
            std::cout << "NR-SEQ-ISOLATION-COMPLETE" << std::endl;
            require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'q',
                    "sequential isolation cleanup acknowledgement missing");
            return 0;
        }

        // Dedicated UE Context Release lifecycle campaign (legacy profile uses an empty profile; duplicate uses full).
        if (const char *releaseKind = std::getenv("RANWEAVE_NR_RELEASE_SCENARIO"))
        {
            runReleaseScenario(n2, releaseKind);
            require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'q',
                    "release scenario cleanup acknowledgement missing");
            return 0;
        }

        const bool full = profile && std::strcmp(profile, "full") == 0;
        const char *dataScenario = std::getenv("RANWEAVE_NR_FIXTURE_DATA_SCENARIO");
        if (full && dataScenario && std::strncmp(dataScenario, "registration-", 13) == 0)
        {
            nas.runRegistrationScenario(dataScenario, full, upf);
            return 0;
        }
        if (full && dataScenario && std::strcmp(dataScenario, "release-duplicate") == 0)
        {
            runReleaseScenario(n2, "duplicate");
            require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'q',
                    "release scenario cleanup acknowledgement missing");
            return 0;
        }
        if (full && dataScenario &&
            (std::strncmp(dataScenario, "service-request-", 16) == 0 ||
             std::strcmp(dataScenario, "radio-link-failure-recovery") == 0))
        {
            nas.runIdleScenario(dataScenario, full, upf);
            return 0;
        }
        if (ipFixture())
        {
            require(full, "IPv6 fixture requires profile 2");
            if (std::strncmp(dataScenario, "qos-", 4) == 0)
            {
                const bool dual = std::strcmp(dataScenario, "qos-ipv4v6") == 0 ||
                                  std::strcmp(dataScenario, "qos-rate-ipv4v6") == 0;
                const int type = dual ? 3 : 1;
                auto address = OctetString::FromHex(dual ? "00000000000012340a460102" : "0a460102");
                nas.establish(1, nas.receiveEstablishment(1, "alpha", type), "alpha", address, true, {}, type);
                nas.establish(2, nas.receiveEstablishment(2, "beta"), "beta", OctetString::FromHex("0a460202"), true);
                std::string operations = rateFixture() ? "xugpaISLLHTmd" : "xugpamd";
                if (sameRateFixture())
                    operations = std::strcmp(dataScenario, "qos-rate-qfi-128") == 0 ? "xugpa" : "";
                if (!rateFixture())
                    operations += std::strcmp(dataScenario, "qos-wrong-transaction") == 0 ? 't' :
                        std::strcmp(dataScenario, "qos-release-pending") == 0 ? 'c' : 'b';
                for (char op : operations)
                {
                    require(readable(STDIN_FILENO, 15000) && std::cin.get() == op, "QoS experiment step not requested");
                    if (op >= 'A' && op <= 'Z')
                        nas.modifyRate(op);
                    else
                        nas.modifyFlow(op, dual);
                }
                if (!operations.empty() && operations.back() == 'c')
                    nas.establish(1, nas.receiveEstablishment(1, "alpha"), "alpha", address, true);
                require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'r', "QoS experiment did not request release");
                nas.release(1, true, rateFixture());
                if (rateFixture())
                {
                    std::cout << "NR-RATE-ALPHA-RELEASED" << std::endl;
                    if (rebuildFixture())
                    {
                        // Re-establish the same PSI without touching the UE bucket.
                        auto rebuilt = nas.establish(
                            1, nas.receiveEstablishment(1, "alpha"), "alpha", address, true);
                        std::cout << "NR-RATE-ALPHA-REBUILT teid=" << rebuilt << std::endl;
                    }
                    require(readable(STDIN_FILENO, 10000) && std::cin.get() == 'r',
                            "rate fixture did not complete the surviving session probes");
                }
                nas.release(2, true);
                n2.releaseContext();
                std::cout << "NR-UE-CONTEXT-RELEASE" << std::endl;
                require(readable(STDIN_FILENO, 12000) && std::cin.get() == 'q', "QoS fixture cleanup acknowledgement missing");
                return 0;
            }
            const int type = std::strcmp(dataScenario, "ipv6") == 0 ? 2 : 3;
            const auto address = OctetString::FromHex(type == 2 ? "0000000000001234" : "00000000000012340a460102");
            const auto alpha = [&] {
                return nas.establish(1, nas.receiveEstablishment(1, "alpha", type), "alpha", address, true, {}, type);
            };
            const auto first = alpha();
            nas.establish(2, nas.receiveEstablishment(2, "beta"), "beta", OctetString::FromHex("0a460202"), true);
            {
                const auto *soak_env = std::getenv("RANWEAVE_SOAK_SECONDS");
                const int soak_ms = soak_env ? std::atoi(soak_env) * 1000 : 0;
                require(readable(STDIN_FILENO, 15000 + soak_ms) && std::cin.get() == 'r',
                        "initial IP test did not request release");
            }
            nas.release(1, true);
            std::cout << "NR-IP-ALPHA-RELEASED" << std::endl;
            require(alpha() != first, "recreated IPv6 session reused a DL TEID");
            require(readable(STDIN_FILENO, 15000) && std::cin.get() == 'r', "recreated IP test did not request release");
            nas.release(1, true);
            std::cout << "NR-IP-ALPHA-RECREATED-RELEASED" << std::endl;
            require(alpha() != first, "pending IPv6 session reused a DL TEID");
            require(readable(STDIN_FILENO, 15000) && std::cin.get() == 'r', "pending IP test did not request release");
            nas.release(1, true);
            nas.release(2, true);
            n2.releaseContext();
            std::cout << "NR-UE-CONTEXT-RELEASE" << std::endl;
            require(readable(STDIN_FILENO, 12000) && std::cin.get() == 'q', "IP fixture cleanup acknowledgement missing");
            return 0;
        }
        const bool d06 = dataScenario && (std::strcmp(dataScenario, "d06-a") == 0 ||
                                          std::strcmp(dataScenario, "d06-b") == 0);
        if (d06)
        {
            const std::string point = std::strcmp(dataScenario, "d06-b") == 0 ? "b" : "a";
            const char *runIdEnv = std::getenv("RANWEAVE_NR_RUN_ID");
            const std::string runId = runIdEnv ? runIdEnv : "";
            const char *gateDir = std::getenv("RANWEAVE_D06_GATE_DIR");
            require(gateDir && *gateDir, "D06 gate dir missing");
            const std::filesystem::path gatePath(gateDir);
            const int pti = nas.receiveEstablishment(1, "alpha");
            // Normal setup to GTP (do NOT await the terminal Setup Response: the injected Release cancels it).
            nas.establishDeferred(1, pti, "alpha", OctetString::FromHex("0a460102"), full);
            // Wait until the gNB GTP seam reaches its legal gate point (still in FIFO for A / produced-not-enqueued
            // for B). The gate file persists for offline recompute; this wait is a bounded readiness loop, not a proof.
            const std::filesystem::path reachedPath = gatePath / ("reached-" + point);
            const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(40);
            while (std::chrono::steady_clock::now() < waitDeadline && !std::filesystem::exists(reachedPath))
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            require(std::filesystem::exists(reachedPath), "D06 gate reached file missing");
            std::cout << "NR-D06-REACHED point=" << point << " run_id=" << runId << std::endl;
            // Inject a real UE Context Release while the target is at the legal gate (the batch is blocked, so
            // acceptance happens with the target still pending). Emit SENT only after the real send returned success.
            n2.sendReleaseCommandFor(n2.ranIdValue(), N2::fixtureAmfId(), n2.ueStreamValue());
            std::cout << "NR-D06-RELEASE-SENT run_id=" << runId << " point=" << point << std::endl;
            // Do NOT release the gate on "sent": wait for the gNB's real acceptance receipt, written by the release
            // branch only AFTER it cancelled the target pending. The receipt token carried here proves the peer learned
            // acceptance causally (not by sleeping/sending), and lets the gNB gate_released witness anchor the order.
            const std::filesystem::path receiptPath = gatePath / "accept-receipt";
            const auto receiptDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(25);
            while (std::chrono::steady_clock::now() < receiptDeadline && !std::filesystem::exists(receiptPath))
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            require(std::filesystem::exists(receiptPath), "D06 acceptance receipt missing");
            std::string receipt;
            {
                std::ifstream in(receiptPath);
                std::stringstream ss;
                ss << in.rdbuf();
                receipt = ss.str();
            }
            const auto receiptInt = [&](const char *key) -> long long {
                const std::string needle = std::string("\"") + key + "\":";
                const auto at = receipt.find(needle);
                return at == std::string::npos ? -1 : std::strtoll(receipt.c_str() + at + needle.size(), nullptr, 10);
            };
            require(receipt.find("\"run_id\":\"" + runId + "\"") != std::string::npos,
                    "D06 receipt run_id does not match this run");
            const long long releaseToken = receiptInt("release_token");
            require(releaseToken > 0, "D06 receipt did not carry a release token");
            std::cout << "NR-D06-ACCEPTED run_id=" << runId << " point=" << point
                      << " receipt_token=" << releaseToken << std::endl;
            // Release the gate only now, recording the observed token so acceptance->gate order stays causally auditable.
            {
                std::ofstream rel(gatePath / ("release-" + point), std::ios::trunc);
                rel << "{\"schema\":\"ngap-d06/1\",\"run_id\":\"" << runId << "\",\"point\":\"" << point
                    << "\",\"observed_release_token\":" << releaseToken << "}";
            }
            const auto audit = n2.awaitUniqueReleaseComplete();
            std::cout << "NR-D06-AUDIT " << audit << std::endl;
            std::cout << "NR-D06-COMPLETE run_id=" << runId << " point=" << point << std::endl;
            require(std::cin.get() == 'q', "D06 cleanup acknowledgement missing");
            return 0;
        }
        const bool tamper = dataScenario && std::strcmp(dataScenario, "drb-tamper") == 0;
        const bool loss = dataScenario && std::strcmp(dataScenario, "drb-loss") == 0;
        const bool pressure = dataScenario && std::strcmp(dataScenario, "drb-pressure") == 0;
        // "release-during-pending-activity" opens a genuine pending window: the relay holds the gNB's
        // RRCReconfiguration toward the UE (see nr_fixture_bearer.py), so the DRB setup transaction never completes and
        // no Setup Response is produced. The peer sends its Setup Request without awaiting the terminal Response, waits
        // until the gNB has emitted the reconfiguration (relay signals rrc-config-pending), and only then injects the
        // UE Context Release Command into the still-pending transaction.
        const bool pendingActivity = dataScenario &&
            (std::strcmp(dataScenario, "release-during-pending-activity") == 0 ||
             std::strcmp(dataScenario, "release-after-setup-failure") == 0);
        const std::string scenario = std::string(dataScenario ? dataScenario : "");
        const bool controlFault = scenario == "drb-timeout" || scenario == "drb-transaction" ||
                                  scenario == "drb-release-config" || scenario == "drb-nas-qfi" ||
                                  scenario == "drb-invalid-lcid" || scenario == "drb-unsupported-pdcp" ||
                                  scenario == "drb-unsupported-rlc";
        if (pendingActivity)
        {
            const int pti = nas.receiveEstablishment(1, "alpha");
            const char *runIdEnv = std::getenv("RANWEAVE_NR_RUN_ID");
            const std::string runId = runIdEnv ? runIdEnv : "";
            if (dataScenario && std::strcmp(dataScenario, "release-after-setup-failure") == 0)
            {
                // Fail-closed negative control: consume the ACTUALLY decoded failed-to-setup Response for the SAME target
                // PSI (recorded before the Release is sent), then send a real Release and require a normal terminal
                // outcome. Emit the real decoded failed PSI (not a constant) plus a post-send Release record so an
                // offline reader can verify the failed item strictly precedes the send and equals the target.
                nas.establish(1, pti, "alpha", OctetString::FromHex("0a460102"), full, "drb-timeout");
                std::cout << "NR-SETUP-FAILED-BEFORE-RELEASE run_id=" << runId
                          << " failed_psi=" << n2.lastFailedPsi() << " target_psi=" << 1
                          << " ran=" << n2.ranIdValue() << " amf=" << N2::fixtureAmfId() << std::endl;
                n2.sendReleaseCommandFor(n2.ranIdValue(), N2::fixtureAmfId(), n2.ueStreamValue());
                std::cout << "NR-PEER-RELEASE run_id=" << runId << " ran=" << n2.ranIdValue()
                          << " amf=" << N2::fixtureAmfId() << " stream=" << n2.ueStreamValue()
                          << " psi=" << 1 << std::endl;
                const auto audit = n2.awaitUniqueReleaseComplete();
                std::cout << "NR-RELEASE-AFTER-FAILURE-AUDIT " << audit << std::endl;
                std::cout << "NR-RELEASE-AFTER-FAILURE-COMPLETE run_id=" << runId << std::endl;
                require(std::cin.get() == 'q', "negative-order cleanup acknowledgement missing");
                return 0;
            }
            // Positive: AMF-initiated DRB setup without awaiting the terminal Response; the relay holds the UE's
            // RRCReconfigurationComplete toward the gNB so the setup transaction stays genuinely pending and only then
            // is the UE Context Release Command injected into the real pending window.
            nas.establishDeferred(1, pti, "alpha", OctetString::FromHex("0a460102"), full);
            waitForFixtureEvent("rrc-config-pending");
            std::cout << "NR-PENDING-AT-RELEASE observed=1" << std::endl;
            n2.sendReleaseCommandFor(n2.ranIdValue(), N2::fixtureAmfId(), n2.ueStreamValue());
            // Emit the SENT record only AFTER sendReleaseCommandFor returned success (a real send, not an intent).
            std::cout << "NR-PEER-RELEASE run_id=" << runId << " ran=" << n2.ranIdValue()
                      << " amf=" << N2::fixtureAmfId() << " stream=" << n2.ueStreamValue()
                      << " psi=" << 1 << std::endl;
            const auto audit = n2.awaitUniqueReleaseComplete();
            std::cout << "NR-PENDING-ACTIVITY-AUDIT " << audit << std::endl;
            std::cout << "NR-PENDING-ACTIVITY-RELEASE-COMPLETE" << std::endl;
            // Alpha is an established logical session: the access is released but the CM-IDLE session/TUN is retained.
            waitForTun(endpoint("10.70.1.2", 0), true);
            require(std::cin.get() == 'q', "pending-activity cleanup acknowledgement missing");
            return 0;
        }
        int aPti = nas.receiveEstablishment(1, "alpha");
        int bPti = nas.receiveEstablishment(2, "beta");
        if (full)
        {
            n2.sessionSetup(1, OctetString::FromHex("7e02"), true, true, false);
            require(tunFor(endpoint("10.70.1.2", 0)).empty(), "unsupported security created a TUN");
            std::cout << "NR-DRB-SECURITY-POLICY-REFUSED" << std::endl;
        }
        auto aTeid = nas.establish(1, aPti, "alpha", OctetString::FromHex("0a460102"), full, controlFault ? scenario : "");
        if (controlFault)
        {
            n2.waitForContextReleaseRequest();
            n2.releaseContext();
            // drb-timeout, drb-transaction and drb-release-config deliver the
            // NAS PDU Session Establishment Accept before the access DRB setup
            // fails. The logical session/TUN is retained in CM-IDLE; the other
            // control faults fail before the session is established and must
            // leave no TUN.
            const bool sessionRetained = scenario == "drb-timeout" ||
                                         scenario == "drb-transaction" ||
                                         scenario == "drb-release-config";
            waitForTun(endpoint("10.70.1.2", 0), sessionRetained);
            require(tunFor(endpoint("10.70.2.2", 0)).empty(), "unconfigured sibling received a TUN");
            std::cout << (sessionRetained ? "NR-DRB-ACCESS-FAILURE-SESSION-RETAINED"
                                         : "NR-DRB-FAILED-SETUP-CLEANED")
                      << std::endl;
            require(std::cin.get() == 'q', "control-fault cleanup acknowledgement missing");
            return 0;
        }
        auto bTeid = nas.establish(2, bPti, "beta", OctetString::FromHex("0a460202"), full);
        require(aTeid != bTeid, "two live sessions received the same DL TEID");
        n2.sessionSetup(1, OctetString::Empty(), true, full);
        Traffic a(upf, aTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9", sessionQfi(1, full));
        Traffic b(upf, bTeid, ulTeid(2), 2, "10.70.2.2", "10.70.2.9", sessionQfi(2, full));
        a.uplink("alpha-from-ue");
        a.downlink("alpha-from-upf");
        if (tamper)
        {
            a.uplink("alpha-tamper-payload", false);
            a.uplink("alpha-tamper-mac", false);
            std::cout << "NR-DRB-TAMPER-NO-N3-DELIVERY" << std::endl;
        }
        b.expectQuiet();
        if (full)
            a.downlink("wrong-alpha-qfi", false, 0, sessionQfi(2, full));
        if (pressure)
        {
            a.admissionBurst();
            waitForFixtureEvent("drb-admission-blocked");
        }
        b.uplink("beta-from-ue");
        if (pressure)
        {
            std::ofstream delivered("drb-sibling-delivered");
            require(delivered.good(), "unable to signal verified Beta delivery");
        }
        b.downlink("beta-from-upf");
        if (pressure)
        {
            waitForFixtureEvent("drb-admission-drained");
            a.uplink("alpha-after-pressure");
            std::cout << "NR-DRB-ADMISSION-RECOVERED" << std::endl;
        }
        a.expectQuiet();
        n2.paging();

        // These probes exceed the initial 128/120 byte allowances plus
        // replenishment during the bounded fixture steps. DL stays within
        // the session's initial 512 bytes to exercise the UE aggregate.
        a.uplink(std::string(484, 'u'), false);
        a.downlink(std::string(412, 'd'), false);

        if (loss)
            a.downlink("alpha-pending-am-release");
        nas.release(1, full);
        a.released();
        b.downlink("retired-alpha-teid", false, aTeid);
        b.downlink(std::string(412, 'd'), false);
        b.uplink("beta-after-alpha-release");
        b.downlink("beta-after-alpha-release");
        std::cout << "NR-MULTI-SESSION-ISOLATION" << std::endl;

        // A released configured session is requested again by the UE. Keep
        // these verified, protected requests pending to observe cleanup with
        // no new NGAP resource or TUN allocated.
        const int retryPti = nas.receiveEstablishment(1, "alpha");
        std::unique_ptr<Traffic> recreated;
        if (full)
        {
            const auto recreatedTeid = nas.establish(1, retryPti, "alpha", OctetString::FromHex("0a460102"), full);
            require(recreatedTeid != aTeid && recreatedTeid != bTeid, "recreated session reused a downlink TEID");
            recreated = std::make_unique<Traffic>(upf, recreatedTeid, ulTeid(1), 1, "10.70.1.2", "10.70.1.9",
                                                  sessionQfi(1, full));
            recreated->uplink("alpha-recreated");
            recreated->downlink("alpha-recreated");
            // Leave Alpha active to exercise whole-context cleanup of an established DRB.
            std::cout << "NR-DRB-SESSION-RECREATED" << std::endl;
        }
        nas.release(2, full);
        b.released();
        b.downlink("retired-beta-teid", false);
        nas.receiveEstablishment(2, "beta");
        n2.releaseContext();
        if (recreated)
        {
            // Access release must preserve the established PDU session and TUN
            // in CM-IDLE; only the access-side tunnel is retired.
            recreated->downlink("retired-context-teid", false);
        }
        std::cout << "NR-UE-CONTEXT-RELEASE" << std::endl;
        // The runner stops the production gNB/UE before closing N2.
        require(readable(STDIN_FILENO, 20000) && std::cin.get() == 'q', "runner cleanup acknowledgement missing");
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "NR integration peer: " << error.what() << std::endl;
        return 1;
    }
}
