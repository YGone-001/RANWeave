#include "task.hpp"
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/overload.hpp>
#include "utils.hpp"

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <string>
#include <vector>

#include <nr/gnb/app/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <nr/gnb/sctp/task.hpp>

#include <asn/ngap/ASN_NGAP_AMFConfigurationUpdate.h>
#include <asn/ngap/ASN_NGAP_AMFConfigurationUpdateAcknowledge.h>
#include <asn/ngap/ASN_NGAP_CriticalityDiagnostics.h>
#include <asn/ngap/ASN_NGAP_CriticalityDiagnostics-IE-List.h>
#include <asn/ngap/ASN_NGAP_CriticalityDiagnostics-IE-Item.h>
#include <asn/ngap/ASN_NGAP_TriggeringMessage.h>
#include <asn/ngap/ASN_NGAP_TypeOfError.h>
#include <asn/ngap/ASN_NGAP_AMFNameVisibleString.h>
#include <asn/ngap/ASN_NGAP_AMFNameUTF8String.h>
#include <asn/ngap/ASN_NGAP_Extended-AMFName.h>
#include <asn/ngap/ASN_NGAP_PLMNIdentity.h>
#include <asn/ngap/ASN_NGAP_PLMNSupportList.h>
#include <asn/ngap/ASN_NGAP_RelativeAMFCapacity.h>
#include <asn/ngap/ASN_NGAP_S-NSSAI.h>
#include <asn/ngap/ASN_NGAP_SD.h>
#include <asn/ngap/ASN_NGAP_SST.h>
#include <asn/ngap/ASN_NGAP_ServedGUAMIList.h>
#include <asn/ngap/ASN_NGAP_SliceSupportList.h>
#include <asn/ngap/ASN_NGAP_AMF-TNLAssociationToAddList.h>
#include <asn/ngap/ASN_NGAP_AMF-TNLAssociationToRemoveList.h>
#include <asn/ngap/ASN_NGAP_AMF-TNLAssociationToUpdateList.h>
#include <asn/ngap/ASN_NGAP_AMFConfigurationUpdateFailure.h>
#include <asn/ngap/ASN_NGAP_AMFName.h>
#include <asn/ngap/ASN_NGAP_BroadcastPLMNItem.h>
#include <asn/ngap/ASN_NGAP_ErrorIndication.h>
#include <asn/ngap/ASN_NGAP_GlobalGNB-ID.h>
#include <asn/ngap/ASN_NGAP_InitiatingMessage.h>
#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_NGSetupRequest.h>
#include <asn/ngap/ASN_NGAP_OverloadStartNSSAIItem.h>
#include <asn/ngap/ASN_NGAP_PLMNSupportItem.h>
#include <asn/ngap/ASN_NGAP_ProtocolExtensionContainer.h>
#include <asn/ngap/ASN_NGAP_ProtocolExtensionField.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_RAT-Information.h>
#include <asn/ngap/ASN_NGAP_ServedGUAMIItem.h>
#include <asn/ngap/ASN_NGAP_SliceSupportItem.h>
#include <asn/ngap/ASN_NGAP_SupportedTAItem.h>

namespace nr::gnb
{

// Maps the configured cell access type to the NGAP RAT-Information value
// (3GPP TS 38.413). Returns true and sets 'out' for NTN access types;
// returns false for terrestrial NR, where RAT-Information is not signalled.
static bool CellAccessTypeToRatInformation(ECellAccessType type, ASN_NGAP_RAT_Information_t &out)
{
    switch (type)
    {
    case ECellAccessType::NrLeo:
        out = ASN_NGAP_RAT_Information_nR_LEO;
        return true;
    case ECellAccessType::NrMeo:
        out = ASN_NGAP_RAT_Information_nR_MEO;
        return true;
    case ECellAccessType::NrGeo:
        out = ASN_NGAP_RAT_Information_nR_GEO;
        return true;
    case ECellAccessType::NrOthersat:
        out = ASN_NGAP_RAT_Information_nR_OTHERSAT;
        return true;
    default:
        return false;
    }
}

struct ConfigParseError
{
    NgapCause cause{};
    const char *reason{};
    std::optional<NgapConfigNotice> notice{};
};

static NgapAmfConfigSnapshot CaptureAmfConfig(const NgapAmfContext &amf)
{
    return NgapAmfConfigSnapshot{amf.amfName, amf.relativeCapacity, amf.servedGuamiList, amf.plmnSupportList};
}

static void CommitAmfConfig(NgapAmfContext &amf, NgapAmfConfigSnapshot &&snapshot)
{
    amf.amfName = std::move(snapshot.amfName);
    amf.relativeCapacity = snapshot.relativeCapacity;
    amf.servedGuamiList = std::move(snapshot.servedGuamiList);
    amf.plmnSupportList = std::move(snapshot.plmnSupportList);
}

static bool AsnConstraintsHold(const asn_TYPE_descriptor_t &desc, const void *value)
{
    if (value == nullptr)
        return false;
    char errorBuffer[512];
    size_t len = sizeof(errorBuffer);
    return asn_check_constraints(&desc, value, errorBuffer, &len) == 0;
}

static std::string AsnStringValue(const OCTET_STRING_t &value)
{
    if (value.buf == nullptr || value.size == 0)
        return {};
    return std::string(reinterpret_cast<const char *>(value.buf), value.size);
}

// A PLMN identity is three BCD octets: MCC digits 0..9; a 3-digit MNC uses 0..9 in every nibble, and a 2-digit MNC
// uses filler 0xF in the high nibble of octet 2 with 0..9 in octet 3. The ASN.1 constraint only checks SIZE(3).
static bool PlmnOctetsAreSemantic(const ASN_NGAP_PLMNIdentity_t &value)
{
    if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_PLMNIdentity, &value) || value.size != 3 || value.buf == nullptr)
        return false;
    const uint8_t b0 = value.buf[0];
    const uint8_t b1 = value.buf[1];
    const uint8_t b2 = value.buf[2];
    if ((b0 & 0x0f) > 9 || (b0 >> 4) > 9 || (b1 & 0x0f) > 9)
        return false;
    const uint8_t mncHigh = b1 >> 4;
    if (mncHigh == 0x0f)
        return (b2 & 0x0f) <= 9 && (b2 >> 4) <= 9;
    return mncHigh <= 9 && (b2 & 0x0f) <= 9 && (b2 >> 4) <= 9;
}

template <typename Container>
static std::optional<ConfigParseError> CheckNestedExtensions(const void *raw, std::initializer_list<long> rejectIds,
                                                             std::initializer_list<long> ignoreIds,
                                                             std::vector<NgapConfigNotice> *notices)
{
    if (raw == nullptr)
        return std::nullopt;
    const auto *container = reinterpret_cast<const Container *>(raw);
    if (container->list.count < 0 || (container->list.count > 0 && container->list.array == nullptr))
        return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message,
                                "malformed nested extension container"};
    for (int i = 0; i < container->list.count; ++i)
    {
        const auto *ext = container->list.array[i];
        if (ext == nullptr)
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message,
                                    "null nested extension"};
        bool knownReject = false;
        bool knownIgnore = false;
        for (const long id : rejectIds)
            knownReject = knownReject || ext->id == id;
        for (const long id : ignoreIds)
            knownIgnore = knownIgnore || ext->id == id;
        if (knownReject)
        {
            if (ext->criticality != ASN_NGAP_Criticality_reject)
                return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message,
                                        "nested extension criticality does not match its definition"};
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "unsupported nested extension with reject criticality",
                                    NgapConfigNotice{ext->id, ext->criticality}};
        }
        if (knownIgnore)
        {
            if (ext->criticality != ASN_NGAP_Criticality_ignore)
                return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message,
                                        "nested extension criticality does not match its definition"};
            continue;
        }
        if (ext->criticality == ASN_NGAP_Criticality_reject)
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "unknown nested extension with reject criticality",
                                    NgapConfigNotice{ext->id, ext->criticality}};
        if (ext->criticality == ASN_NGAP_Criticality_notify)
        {
            if (notices != nullptr)
                notices->push_back(NgapConfigNotice{ext->id, ext->criticality});
        }
    }
    return std::nullopt;
}

static std::optional<ConfigParseError> ParseServedGuamiList(const ASN_NGAP_ServedGUAMIList_t &list,
                                                           std::vector<ServedGuami> &out,
                                                           std::vector<NgapConfigNotice> *notices = nullptr)
{
    if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_ServedGUAMIList, &list) || list.list.count < 1 || list.list.count > 256 ||
        list.list.array == nullptr)
        return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                "Served GUAMI List violates ASN.1 constraints"};
    std::vector<ServedGuami> parsed;
    parsed.reserve(static_cast<size_t>(list.list.count));
    for (int i = 0; i < list.list.count; ++i)
    {
        const auto *item = list.list.array[i];
        if (item == nullptr || !AsnConstraintsHold(asn_DEF_ASN_NGAP_ServedGUAMIItem, item))
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "Served GUAMI Item violates ASN.1 constraints"};
        if (!PlmnOctetsAreSemantic(item->gUAMI.pLMNIdentity))
            return ConfigParseError{NgapCause::Protocol_semantic_error, "invalid PLMN identity in Served GUAMI Item"};
        ServedGuami served;
        ngap_utils::GuamiFromAsn_Ref(item->gUAMI, served.guami);
        if (item->backupAMFName != nullptr)
        {
            if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_AMFName, item->backupAMFName))
                return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                        "Backup AMF Name violates ASN.1 constraints"};
            served.backupAmfName = asn::GetPrintableString(*item->backupAMFName);
        }
        if (auto extError = CheckNestedExtensions<ASN_NGAP_ProtocolExtensionContainer_174P303>(
                item->iE_Extensions, {}, {ASN_NGAP_ProtocolIE_ID_id_GUAMIType}, notices))
            return extError;
        parsed.push_back(std::move(served));
    }
    out = std::move(parsed);
    return std::nullopt;
}

static std::optional<ConfigParseError> ParsePlmnSupportList(const ASN_NGAP_PLMNSupportList_t &list,
                                                           std::vector<PlmnSupport> &out,
                                                           std::vector<NgapConfigNotice> *notices = nullptr)
{
    if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_PLMNSupportList, &list) || list.list.count < 1 || list.list.count > 12 ||
        list.list.array == nullptr)
        return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                "PLMN Support List violates ASN.1 constraints"};
    std::vector<PlmnSupport> parsed;
    parsed.reserve(static_cast<size_t>(list.list.count));
    for (int i = 0; i < list.list.count; ++i)
    {
        const auto *item = list.list.array[i];
        if (item == nullptr || !AsnConstraintsHold(asn_DEF_ASN_NGAP_PLMNSupportItem, item))
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "PLMN Support Item violates ASN.1 constraints"};
        if (!PlmnOctetsAreSemantic(item->pLMNIdentity))
            return ConfigParseError{NgapCause::Protocol_semantic_error, "invalid PLMN identity in PLMN Support Item"};
        PlmnSupport support;
        ngap_utils::PlmnFromAsn_Ref(item->pLMNIdentity, support.plmn);

        if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_SliceSupportList, &item->sliceSupportList) ||
            item->sliceSupportList.list.count < 1 || item->sliceSupportList.list.count > 1024 ||
            item->sliceSupportList.list.array == nullptr)
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "Slice Support List violates ASN.1 constraints"};
        for (int j = 0; j < item->sliceSupportList.list.count; ++j)
        {
            const auto *sliceItem = item->sliceSupportList.list.array[j];
            if (sliceItem == nullptr || !AsnConstraintsHold(asn_DEF_ASN_NGAP_SliceSupportItem, sliceItem) ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_S_NSSAI, &sliceItem->s_NSSAI) ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_SST, &sliceItem->s_NSSAI.sST) ||
                sliceItem->s_NSSAI.sST.size != 1 || sliceItem->s_NSSAI.sST.buf == nullptr)
                return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                        "Slice Support Item violates ASN.1 constraints"};
            if (sliceItem->s_NSSAI.sD != nullptr &&
                (!AsnConstraintsHold(asn_DEF_ASN_NGAP_SD, sliceItem->s_NSSAI.sD) ||
                 sliceItem->s_NSSAI.sD->size != 3 || sliceItem->s_NSSAI.sD->buf == nullptr))
                return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                        "S-NSSAI SD violates ASN.1 constraints"};
            if (auto extError = CheckNestedExtensions<ASN_NGAP_ProtocolExtensionContainer_174P310>(
                    sliceItem->s_NSSAI.iE_Extensions, {}, {}, notices))
                return extError;
            if (auto extError = CheckNestedExtensions<ASN_NGAP_ProtocolExtensionContainer_174P307>(
                    sliceItem->iE_Extensions, {}, {}, notices))
                return extError;
            support.sliceSupportList.slices.push_back(ngap_utils::SliceSupportFromAsn(*sliceItem));
        }
        if (auto extError = CheckNestedExtensions<ASN_NGAP_ProtocolExtensionContainer_174P266>(
                item->iE_Extensions,
                {ASN_NGAP_ProtocolIE_ID_id_NPN_Support, ASN_NGAP_ProtocolIE_ID_id_ExtendedSliceSupportList},
                {ASN_NGAP_ProtocolIE_ID_id_OnboardingSupport}, notices))
            return extError;
        parsed.push_back(std::move(support));
    }
    out = std::move(parsed);
    return std::nullopt;
}

static std::optional<ConfigParseError> ParseExtendedAmfName(const ASN_NGAP_Extended_AMFName_t &ext,
                                                            std::optional<std::string> &name,
                                                            std::vector<NgapConfigNotice> *notices = nullptr)
{
    if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_Extended_AMFName, &ext))
        return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                "Extended AMF Name violates ASN.1 constraints"};
    if (auto extError = CheckNestedExtensions<ASN_NGAP_ProtocolExtensionContainer_174P83>(ext.iE_Extensions, {}, {}, notices))
        return extError;
    if (ext.aMFNameVisibleString != nullptr)
    {
        if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_AMFNameVisibleString, ext.aMFNameVisibleString) ||
            ext.aMFNameVisibleString->size == 0 || ext.aMFNameVisibleString->buf == nullptr)
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "Extended AMF Name visible string violates ASN.1 constraints"};
        // Extended-AMFName does not define a precedence between its two optional name forms; choose visible
        // deterministically when both are present and disclose that local choice.
        name = AsnStringValue(*ext.aMFNameVisibleString);
        return std::nullopt;
    }
    if (ext.aMFNameUTF8String != nullptr)
    {
        if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_AMFNameUTF8String, ext.aMFNameUTF8String) ||
            ext.aMFNameUTF8String->size == 0 || ext.aMFNameUTF8String->buf == nullptr)
            return ConfigParseError{NgapCause::Protocol_abstract_syntax_error_reject,
                                    "Extended AMF Name UTF-8 string violates ASN.1 constraints"};
        name = AsnStringValue(*ext.aMFNameUTF8String);
    }
    return std::nullopt;
}

static int AmfConfigIeRank(long id)
{
    switch (id)
    {
    case ASN_NGAP_ProtocolIE_ID_id_AMFName: return 1;
    case ASN_NGAP_ProtocolIE_ID_id_ServedGUAMIList: return 2;
    case ASN_NGAP_ProtocolIE_ID_id_RelativeAMFCapacity: return 3;
    case ASN_NGAP_ProtocolIE_ID_id_PLMNSupportList: return 4;
    case ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToAddList: return 5;
    case ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToRemoveList: return 6;
    case ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToUpdateList: return 7;
    case ASN_NGAP_ProtocolIE_ID_id_Extended_AMFName: return 8;
    default: return 0;
    }
}

static bool AssignDefaultAmfConfigs(NgapAmfContext *amf, ASN_NGAP_NGSetupResponse *msg)
{
    auto staged = CaptureAmfConfig(*amf);
    const auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_Extended_AMFName);
    std::optional<std::string> extendedName;
    const bool hasExtended = ie != nullptr;
    if (hasExtended)
    {
        if (ParseExtendedAmfName(ie->Extended_AMFName, extendedName))
            return false;
    }

    if (auto *nameIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMFName))
    {
        if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_AMFName, &nameIe->AMFName))
            return false;
        if (!hasExtended)
            staged.amfName = asn::GetPrintableString(nameIe->AMFName);
    }
    if (hasExtended && extendedName)
        staged.amfName = *extendedName;

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_RelativeAMFCapacity);
    if (ie)
    {
        if (!AsnConstraintsHold(asn_DEF_ASN_NGAP_RelativeAMFCapacity, &ie->RelativeAMFCapacity))
            return false;
        staged.relativeCapacity = ie->RelativeAMFCapacity;
    }

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_ServedGUAMIList);
    if (ie && ParseServedGuamiList(ie->ServedGUAMIList, staged.servedGuamiList))
        return false;

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PLMNSupportList);
    if (ie && ParsePlmnSupportList(ie->PLMNSupportList, staged.plmnSupportList))
        return false;

    CommitAmfConfig(*amf, std::move(staged));
    return true;
}

static void FillCriticalityDiagnostics(ASN_NGAP_CriticalityDiagnostics_t &diag,
                                        const std::vector<NgapConfigNotice> &notices)
{
    diag.procedureCode = asn::New<ASN_NGAP_ProcedureCode_t>();
    *diag.procedureCode = ASN_NGAP_ProcedureCode_id_AMFConfigurationUpdate;
    diag.triggeringMessage = asn::New<ASN_NGAP_TriggeringMessage_t>();
    *diag.triggeringMessage = ASN_NGAP_TriggeringMessage_initiating_message;
    diag.procedureCriticality = asn::New<ASN_NGAP_Criticality_t>();
    *diag.procedureCriticality = ASN_NGAP_Criticality_reject;
    auto *list = asn::New<ASN_NGAP_CriticalityDiagnostics_IE_List_t>();
    for (const auto &notice : notices)
    {
        auto *item = asn::New<ASN_NGAP_CriticalityDiagnostics_IE_Item_t>();
        item->iECriticality = notice.criticality;
        item->iE_ID = notice.id;
        item->typeOfError = ASN_NGAP_TypeOfError_not_understood;
        asn::SequenceAdd(*list, item);
    }
    diag.iEsCriticalityDiagnostics = list;
}

static ASN_NGAP_AMFConfigurationUpdateAcknowledgeIEs *MakeAckDiagnosticsIe(
    const std::vector<NgapConfigNotice> &notices)
{
    auto *ie = asn::New<ASN_NGAP_AMFConfigurationUpdateAcknowledgeIEs>();
    ie->id = ASN_NGAP_ProtocolIE_ID_id_CriticalityDiagnostics;
    ie->criticality = ASN_NGAP_Criticality_ignore;
    ie->value.present = ASN_NGAP_AMFConfigurationUpdateAcknowledgeIEs__value_PR_CriticalityDiagnostics;
    FillCriticalityDiagnostics(ie->value.choice.CriticalityDiagnostics, notices);
    return ie;
}

static ASN_NGAP_AMFConfigurationUpdateFailureIEs *MakeFailureDiagnosticsIe(const NgapConfigNotice &notice)
{
    auto *ie = asn::New<ASN_NGAP_AMFConfigurationUpdateFailureIEs>();
    ie->id = ASN_NGAP_ProtocolIE_ID_id_CriticalityDiagnostics;
    ie->criticality = ASN_NGAP_Criticality_ignore;
    ie->value.present = ASN_NGAP_AMFConfigurationUpdateFailureIEs__value_PR_CriticalityDiagnostics;
    FillCriticalityDiagnostics(ie->value.choice.CriticalityDiagnostics, {notice});
    return ie;
}

bool NgapTask::stageAmfConfigurationUpdate(const NgapAmfContext &amf, ASN_NGAP_AMFConfigurationUpdate *msg,
                                           NgapAmfConfigSnapshot &staged, NgapCause &cause, const char *&reason,
                                           std::vector<NgapConfigNotice> &notices,
                                           std::optional<NgapConfigNotice> &failureNotice)
{
    staged = CaptureAmfConfig(amf);
    reason = nullptr;
    notices.clear();
    failureNotice.reset();
    if (msg == nullptr)
    {
        cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
        reason = "null AMF Configuration Update message";
        return false;
    }
    const auto &ies = msg->protocolIEs;
    if (ies.list.count < 0 || (ies.list.count > 0 && ies.list.array == nullptr))
    {
        cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
        reason = "malformed protocol IE container";
        return false;
    }

    int lastRank = 0;
    bool tnlPresent = false;
    bool hasExtendedName = false;
    std::optional<std::string> extendedName;
    std::optional<std::string> directName;

    for (int i = 0; i < ies.list.count; ++i)
    {
        const auto *ie = ies.list.array[i];
        if (ie == nullptr)
        {
            cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
            reason = "null protocol IE";
            return false;
        }

        const int rank = AmfConfigIeRank(ie->id);
        if (rank > 0)
        {
            if (rank <= lastRank)
            {
                cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                reason = "duplicate or out-of-order AMF Configuration Update IE";
                return false;
            }
            lastRank = rank;
        }

        auto checkCriticality = [&](long expected) {
            if (ie->criticality != expected)
            {
                cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                reason = "IE criticality does not match the AMF Configuration Update definition";
                return false;
            }
            return true;
        };

        if (ie->id == ASN_NGAP_ProtocolIE_ID_id_AMFName)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_reject) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_AMFName ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_AMFName, &ie->value.choice.AMFName))
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "AMF Name IE is malformed";
                }
                return false;
            }
            directName = asn::GetPrintableString(ie->value.choice.AMFName);
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_ServedGUAMIList)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_reject) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_ServedGUAMIList)
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "Served GUAMI List IE is malformed";
                }
                return false;
            }
            if (auto parseError = ParseServedGuamiList(ie->value.choice.ServedGUAMIList, staged.servedGuamiList, &notices))
            {
                cause = parseError->cause;
                reason = parseError->reason;
                failureNotice = parseError->notice;
                return false;
            }
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_RelativeAMFCapacity)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_ignore) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_RelativeAMFCapacity ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_RelativeAMFCapacity, &ie->value.choice.RelativeAMFCapacity))
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "Relative AMF Capacity IE is malformed";
                }
                return false;
            }
            staged.relativeCapacity = ie->value.choice.RelativeAMFCapacity;
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_PLMNSupportList)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_reject) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_PLMNSupportList)
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "PLMN Support List IE is malformed";
                }
                return false;
            }
            if (auto parseError = ParsePlmnSupportList(ie->value.choice.PLMNSupportList, staged.plmnSupportList, &notices))
            {
                cause = parseError->cause;
                reason = parseError->reason;
                failureNotice = parseError->notice;
                return false;
            }
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToAddList)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_ignore) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_AMF_TNLAssociationToAddList ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_AMF_TNLAssociationToAddList,
                                    &ie->value.choice.AMF_TNLAssociationToAddList))
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "AMF TNL Association to Add List IE is malformed";
                }
                return false;
            }
            tnlPresent = true;
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToRemoveList)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_ignore) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_AMF_TNLAssociationToRemoveList ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_AMF_TNLAssociationToRemoveList,
                                    &ie->value.choice.AMF_TNLAssociationToRemoveList))
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "AMF TNL Association to Remove List IE is malformed";
                }
                return false;
            }
            tnlPresent = true;
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToUpdateList)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_ignore) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_AMF_TNLAssociationToUpdateList ||
                !AsnConstraintsHold(asn_DEF_ASN_NGAP_AMF_TNLAssociationToUpdateList,
                                    &ie->value.choice.AMF_TNLAssociationToUpdateList))
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "AMF TNL Association to Update List IE is malformed";
                }
                return false;
            }
            tnlPresent = true;
        }
        else if (ie->id == ASN_NGAP_ProtocolIE_ID_id_Extended_AMFName)
        {
            if (!checkCriticality(ASN_NGAP_Criticality_ignore) ||
                ie->value.present != ASN_NGAP_AMFConfigurationUpdateIEs__value_PR_Extended_AMFName)
            {
                if (reason == nullptr)
                {
                    cause = NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message;
                    reason = "Extended AMF Name IE is malformed";
                }
                return false;
            }
            hasExtendedName = true;
            if (auto parseError = ParseExtendedAmfName(ie->value.choice.Extended_AMFName, extendedName, &notices))
            {
                cause = parseError->cause;
                reason = parseError->reason;
                failureNotice = parseError->notice;
                return false;
            }
        }
        else
        {
            // TS 38.413 §10.3.5: unknown reject rejects the procedure; ignore-and-notify continues and reports the
            // unrecognized IE in Criticality Diagnostics; ignore continues silently.
            if (ie->criticality == ASN_NGAP_Criticality_reject)
            {
                cause = NgapCause::Protocol_abstract_syntax_error_reject;
                reason = "unknown protocol IE with reject criticality";
                failureNotice = NgapConfigNotice{ie->id, ie->criticality};
                return false;
            }
            if (ie->criticality == ASN_NGAP_Criticality_notify)
                notices.push_back(NgapConfigNotice{ie->id, ie->criticality});
        }
    }

    if (hasExtendedName)
    {
        // TS 38.413: when Extended AMF Name is included, the AMF Name IE shall be ignored.
        if (extendedName)
            staged.amfName = *extendedName;
    }
    else if (directName)
        staged.amfName = *directName;

    if (tnlPresent)
    {
        cause = NgapCause::Transport_unspecified;
        reason = "AMF TNL Association add/remove/update is not supported";
        return false;
    }
    return true;
}

bool NgapTask::publishAmfConfigUpdate(int amfId, int generation, NgapAmfConfigSnapshot &&staged,
                                      NgapPreparedNonUe &&prepared)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr || generation == 0 || generation != amf->generation || amf->state != EAmfState::CONNECTED ||
        !amf->ngapReady)
        return false;

    auto previous = CaptureAmfConfig(*amf);
    CommitAmfConfig(*amf, std::move(staged));
    if (!enqueuePreparedNgapNonUeAttempt(amfId, std::move(prepared), generation))
    {
        CommitAmfConfig(*amf, std::move(previous));
        return false;
    }
    return true;
}

void NgapTask::handleAssociationSetup(int amfId, int ascId, int inCount, int outCount)
{
    auto *amf = findAmfContext(amfId);
    if (amf != nullptr)
    {
        amf->association.associationId = amfId;
        amf->association.inStreams = inCount;
        amf->association.outStreams = outCount;
        amf->retryAttempt = 0;
        amf->retryScheduled = false;
        // The association is up: any reconnect timer for this endpoint is moot and must not open a second attempt.
        cancelAmfTimer(amf->reconnectTimerId);

        sendNgSetupRequest(amf->ctxId);
    }
}

void NgapTask::handleAssociationShutdown(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    m_logger->err("Association terminated for AMF[%d]", amfId);
    m_logger->debug("Removing AMF context[%d]", amfId);

    const bool wasReady = amf->ngapReady;
    amf->state = EAmfState::NOT_CONNECTED;
    amf->ngapReady = false;
    // The association is gone: cancel the Setup deadline arm so it cannot retire a future attempt, but leave any
    // already-pending reconnect arm alone (it stays the single pending retry for this endpoint).
    cancelAmfTimer(amf->setupTimerId);
    // Retire this attempt's partial-reset requests/waiters so no old ACK can be delivered into a newer attempt.
    clearResetStateForAmf(amfId);
    // Retire any gNB-initiated Full/Partial Reset record (finish its guard/timer); a new attempt must not inherit an old one.
    clearGnbResetForAmf(amfId);
    // AMF overload policy is attempt-owned too: association loss retires it before any reconnect/fresh NG Setup.
    const bool overloadCleared = clearAmfOverloadPolicy(amfId, "association-shutdown");
    if (overloadCleared)
    {
        ++m_overloadRevision;
        publishOverloadPolicy("association-shutdown");
    }
    else
        refreshOverloadPolicyPublication("association-shutdown");

    auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_CLOSE);
    w->clientId = amfId;
    w->generation = amf->generation;
    m_base->sctpTask->push(std::move(w));

    // Release every UE owned by this association, regardless of profile, so a legacy association shutdown cannot leave
    // orphaned NGAP UE contexts referencing a deleted AMF. Radio/user-plane teardown messages stay profile-specific.
    std::vector<int> detached;
    for (const auto &[id, ue] : m_ueCtx)
    {
        if (!ue || ue->associatedAmfId != amfId)
            continue;
        if (m_base->config->rlsBearerAware)
        {
            auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
            release->ueId = id;
            release->radioEpoch = ue->radioEpoch;
            m_base->rrcTask->push(std::move(release));
            auto cleanup = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
            cleanup->ueId = id;
            m_base->gtpTask->push(std::move(cleanup));
        }
        detached.push_back(id);
    }
    for (const int id : detached)
        deleteUeContext(id);

    if (wasReady)
    {
        auto down = std::make_unique<NmGnbStatusUpdate>(NmGnbStatusUpdate::NGAP_IS_UP);
        down->isNgapUp = false;
        m_base->appTask->push(std::move(down));
    }

    // Keep the configured endpoint context and schedule a bounded reconnect for the same AMF (no gNB restart).
    scheduleReconnect(amfId);
}

void NgapTask::connectAmf(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    // A fresh transport attempt must never inherit the retired attempt's overload policy.
    if (clearAmfOverloadPolicy(amfId, "connect-new-attempt"))
    {
        ++m_overloadRevision;
        publishOverloadPolicy("connect-new-attempt");
    }
    else
        refreshOverloadPolicyPublication("connect-new-attempt");
    // Allocate a fresh, unmixable transport generation for this attempt BEFORE issuing the connect request; every SCTP
    // event of this attempt carries it, so a late event from a previous attempt is rejected by generation.
    amf->generation++;
    cancelAmfTimer(amf->setupTimerId); // an old attempt's Setup deadline must not survive into this generation
    auto msg = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_REQUEST);
    msg->clientId = amf->ctxId;
    msg->generation = amf->generation;
    msg->localAddress = m_base->config->ngapIp;
    msg->localPort = 0;
    msg->remoteAddress = amf->address;
    msg->remotePort = amf->port;
    msg->ppid = sctp::PayloadProtocolId::NGAP;
    msg->associatedTask = this;
    m_base->sctpTask->push(std::move(msg));
}

void NgapTask::scheduleReconnect(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr || amf->retryScheduled)
        return;
    // Bounded exponential backoff: 200ms, 400ms, 800ms, ... capped at 5000ms. One pending attempt per endpoint; the
    // loop never stops permanently (a long outage keeps retrying at the capped rate).
    int64_t delayMs = 200;
    for (int i = 0; i < amf->retryAttempt && delayMs < 5000; ++i)
        delayMs = delayMs * 2 > 5000 ? 5000 : delayMs * 2;
    amf->retryAttempt++;
    amf->retryScheduled = true;
    m_logger->info("AMF[%d] unreachable; reconnect attempt %d scheduled in %lld ms", amfId, amf->retryAttempt,
                   static_cast<long long>(delayMs));
    amf->reconnectTimerId = armAmfTimer(AmfTimerArm::Kind::Reconnect, amfId, amf->generation, delayMs);
}

void NgapTask::onReconnectTimer(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    // The timer dispatch already confirmed this arm is current (registered + same generation); consume the pending
    // flag.
    amf->retryScheduled = false;
    amf->reconnectTimerId = 0;
    if (amf->state != EAmfState::CONNECTED)
        connectAmf(amfId);
}

void NgapTask::handleConnectionFailed(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    m_logger->warn("AMF[%d] SCTP connection failed; scheduling bounded reconnect", amfId);
    // No transport was installed by a failed connect, so retire without emitting a close.
    retireAmfAttempt(amfId, false, "connection-failed");
}

void NgapTask::onSetupTimeout(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    if (amf->state != EAmfState::WAITING_NG_SETUP)
        return; // already connected or already retired by another path
    m_logger->warn("AMF[%d] NG Setup not received within deadline; retiring attempt and retrying", amfId);
    retireAmfAttempt(amfId, true, "setup-timeout");
}

void NgapTask::retireAmfAttempt(int amfId, bool closeTransport, const char *reason)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    // Invalidate this attempt's Setup arm first, so its pending deadline can never fire against a later attempt.
    cancelAmfTimer(amf->setupTimerId);
    if (closeTransport)
    {
        // Retire the live transport for this exact attempt before any new one can be installed. The generation tag
        // makes the SCTP task ignore the close if the entry has already moved on to a newer attempt.
        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_CLOSE);
        w->clientId = amfId;
        w->generation = amf->generation;
        m_base->sctpTask->push(std::move(w));
    }
    amf->state = EAmfState::NOT_CONNECTED;
    amf->ngapReady = false;
    // Retiring an attempt clears only this owner's policy and publishes a non-enforcing snapshot for any remaining
    // readiness state; a later READY attempt starts clean.
    if (clearAmfOverloadPolicy(amfId, reason))
    {
        ++m_overloadRevision;
        publishOverloadPolicy(reason);
    }
    else
        refreshOverloadPolicyPublication(reason);
    m_logger->debug("AMF[%d] attempt retired (%s); scheduling bounded retry", amfId, reason);
    scheduleReconnect(amfId);
}

int NgapTask::armAmfTimer(AmfTimerArm::Kind kind, int amfId, int generation, int64_t delayMs)
{
    const int timerId = m_nextAmfTimerId++;
    m_amfTimers[timerId] = AmfTimerArm{kind, amfId, generation};
    if (!setTimer(timerId, delayMs))
    {
        m_amfTimers.erase(timerId); // the task is stopping: the arm was never installed
        return 0;
    }
    return timerId;
}

void NgapTask::cancelAmfTimer(int &timerId)
{
    if (timerId == 0)
        return;
    m_amfTimers.erase(timerId); // a later expiry of this id becomes a no-op
    timerId = 0;
}

void NgapTask::sendNgSetupRequest(int amfId)
{
    m_logger->debug("Sending NG Setup Request");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    amf->state = EAmfState::WAITING_NG_SETUP;

    // Bounded Setup wait: a silent/failed peer must not leave the attempt stuck in WAITING forever. Each entry into
    // WAITING arms a fresh, uniquely-identified deadline; a re-arm at the same stage first invalidates the previous
    // arm so only the newest deadline can ever fire for this attempt.
    cancelAmfTimer(amf->setupTimerId);
    amf->setupTimerId = armAmfTimer(AmfTimerArm::Kind::SetupDeadline, amf->ctxId, amf->generation, 5000);

    // TODO: this procedure also re-initialises the NGAP UE-related contexts (if any)
    //  and erases all related signalling connections in the two nodes like an NG Reset procedure would do.
    //  More on 38.413 8.7.1.1

    auto *globalGnbId = asn::New<ASN_NGAP_GlobalGNB_ID>();
    globalGnbId->gNB_ID.present = ASN_NGAP_GNB_ID_PR_gNB_ID;
    auto gnbIdLength = m_base->config->gnbIdLength;
    auto bitsToShift = 32 - gnbIdLength;
    asn::SetBitString(globalGnbId->gNB_ID.choice.gNB_ID, octet4{m_base->config->getGnbId() << bitsToShift},
                      static_cast<size_t>(gnbIdLength));
    asn::SetOctetString3(globalGnbId->pLMNIdentity, ngap_utils::PlmnToOctet3(m_base->config->plmn));

    auto *ieGlobalGnbId = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    ieGlobalGnbId->id = ASN_NGAP_ProtocolIE_ID_id_GlobalRANNodeID;
    ieGlobalGnbId->criticality = ASN_NGAP_Criticality_reject;
    ieGlobalGnbId->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_GlobalRANNodeID;
    ieGlobalGnbId->value.choice.GlobalRANNodeID.present = ASN_NGAP_GlobalRANNodeID_PR_globalGNB_ID;
    ieGlobalGnbId->value.choice.GlobalRANNodeID.choice.globalGNB_ID = globalGnbId;

    auto *ieRanNodeName = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    ieRanNodeName->id = ASN_NGAP_ProtocolIE_ID_id_RANNodeName;
    ieRanNodeName->criticality = ASN_NGAP_Criticality_ignore;
    ieRanNodeName->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_RANNodeName;
    asn::SetPrintableString(ieRanNodeName->value.choice.RANNodeName, m_base->config->name);

    auto *broadcastPlmn = asn::New<ASN_NGAP_BroadcastPLMNItem>();
    asn::SetOctetString3(broadcastPlmn->pLMNIdentity, ngap_utils::PlmnToOctet3(m_base->config->plmn));
    for (auto &nssai : m_base->config->nssai.slices)
    {
        auto *item = asn::New<ASN_NGAP_SliceSupportItem>();
        asn::SetOctetString1(item->s_NSSAI.sST, static_cast<uint8_t>(nssai.sst));
        if (nssai.sd.has_value())
        {
            item->s_NSSAI.sD = asn::New<ASN_NGAP_SD_t>();
            asn::SetOctetString3(*item->s_NSSAI.sD, octet3{nssai.sd.value()});
        }
        asn::SequenceAdd(broadcastPlmn->tAISliceSupportList, item);
    }

    auto *supportedTa = asn::New<ASN_NGAP_SupportedTAItem>();
    asn::SetOctetString3(supportedTa->tAC, octet3{m_base->config->tac});
    asn::SequenceAdd(supportedTa->broadcastPLMNList, broadcastPlmn);

    // For NTN cells, advertise the RAT-Information (orbit class) of this TAC
    // via the SupportedTAItem extension (38.413). This is the per-TAC signal
    // an AMF uses to classify NR-NTN access; it complements the per-UE
    // NRNTN-TAI-Information extension carried in UserLocationInformation.
    ASN_NGAP_RAT_Information_t ratInformation;
    if (CellAccessTypeToRatInformation(m_base->config->cellAccessType, ratInformation))
    {
        // iE_Extensions is generically typed; asn1c emits a specific container
        // type (named after its SEQUENCE position in the schema) which must be
        // cast to the generic pointer.
        auto *extContainer = asn::New<ASN_NGAP_ProtocolExtensionContainer_174P317>();
        supportedTa->iE_Extensions = reinterpret_cast<ASN_NGAP_ProtocolExtensionContainer *>(extContainer);

        auto *ext = asn::New<ASN_NGAP_SupportedTAItem_ExtIEs>();
        ext->id = ASN_NGAP_ProtocolIE_ID_id_RAT_Information;
        // RAT-Information is defined CRITICALITY reject in SupportedTAItem-ExtIEs
        // (3GPP TS 38.413); a receiver that cannot comprehend it must reject the
        // NG Setup rather than silently treat the cell as terrestrial.
        ext->criticality = ASN_NGAP_Criticality_reject;
        ext->extensionValue.present = ASN_NGAP_SupportedTAItem_ExtIEs__extensionValue_PR_RAT_Information;
        ext->extensionValue.choice.RAT_Information = ratInformation;

        asn::SequenceAdd(*extContainer, ext);
    }

    auto *ieSupportedTaList = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    ieSupportedTaList->id = ASN_NGAP_ProtocolIE_ID_id_SupportedTAList;
    ieSupportedTaList->criticality = ASN_NGAP_Criticality_reject;
    ieSupportedTaList->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_SupportedTAList;
    asn::SequenceAdd(ieSupportedTaList->value.choice.SupportedTAList, supportedTa);

    auto *iePagingDrx = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    iePagingDrx->id = ASN_NGAP_ProtocolIE_ID_id_DefaultPagingDRX;
    iePagingDrx->criticality = ASN_NGAP_Criticality_ignore;
    iePagingDrx->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_PagingDRX;
    iePagingDrx->value.choice.PagingDRX = ngap_utils::PagingDrxToAsn(m_base->config->pagingDrx);

    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_NGSetupRequest>(
        {ieGlobalGnbId, ieRanNodeName, ieSupportedTaList, iePagingDrx});

    sendNgapNonUe(amfId, pdu);
}

void NgapTask::receiveNgSetupResponse(int amfId, ASN_NGAP_NGSetupResponse *msg)
{
    m_logger->debug("NG Setup Response received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // Only a decoded response that arrives while this exact attempt is waiting for it may settle the attempt. A
    // duplicate, a late response after the attempt was already settled, or a response in any other state is a no-op.
    if (amf->state != EAmfState::WAITING_NG_SETUP)
    {
        m_logger->warn("Ignoring NG Setup Response for AMF[%d] in state %d (not waiting)", amfId,
                       static_cast<int>(amf->state));
        return;
    }

    // Settle once: retire this attempt's Setup deadline and any pending reconnect arm, then flip to READY.
    cancelAmfTimer(amf->setupTimerId);
    cancelAmfTimer(amf->reconnectTimerId);

    if (!AssignDefaultAmfConfigs(amf, msg))
    {
        m_logger->err("Ignoring malformed NG Setup Response for AMF[%d] (generation %d)", amfId, amf->generation);
        return;
    }

    amf->state = EAmfState::CONNECTED;
    amf->ngapReady = true;
    amf->retryAttempt = 0;
    amf->retryScheduled = false;
    // Fresh READY attempt never inherits a policy (defensive: retirement/connect already cleared it); only re-evaluate
    // whether an existing policy on another AMF must stop being published as this association became READY.
    if (clearAmfOverloadPolicy(amfId, "fresh-ng-setup"))
        ++m_overloadRevision;
    refreshOverloadPolicyPublication("fresh-ng-setup");
    m_logger->info("NG Setup procedure is successful (generation %d)", amf->generation);

    if (!m_isInitialized && std::all_of(m_amfCtx.begin(), m_amfCtx.end(),
                                        [](auto &amfCtx) { return amfCtx.second->state == EAmfState::CONNECTED; }))
    {
        m_isInitialized = true;

        auto update = std::make_unique<NmGnbStatusUpdate>(NmGnbStatusUpdate::NGAP_IS_UP);
        update->isNgapUp = true;
        m_base->appTask->push(std::move(update));

        m_base->rrcTask->push(std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::RADIO_POWER_ON));
    }
    else if (m_isInitialized)
    {
        // Recovery of an already-initialized gNB: re-announce NGAP up without re-initialising RRC/resources.
        auto update = std::make_unique<NmGnbStatusUpdate>(NmGnbStatusUpdate::NGAP_IS_UP);
        update->isNgapUp = true;
        m_base->appTask->push(std::move(update));
    }
}

void NgapTask::receiveNgSetupFailure(int amfId, ASN_NGAP_NGSetupFailure *msg)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // A decoded failure only settles the attempt that is actually waiting for a Setup outcome. Late/duplicate
    // failures in any other state change nothing.
    if (amf->state != EAmfState::WAITING_NG_SETUP)
    {
        m_logger->warn("Ignoring NG Setup Failure for AMF[%d] in state %d (not waiting)", amfId,
                       static_cast<int>(amf->state));
        return;
    }

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_Cause);
    if (ie)
        m_logger->err("NG Setup procedure is failed. Cause: %s", ngap_utils::CauseToString(ie->Cause).c_str());
    else
        m_logger->err("NG Setup procedure is failed.");

    // A decoded failure retires the live transport before scheduling the single retry, exactly like a silent timeout.
    retireAmfAttempt(amfId, true, "setup-failure");
}

void NgapTask::receiveErrorIndication(int amfId, ASN_NGAP_ErrorIndication *msg)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
    {
        m_logger->err("Error indication received with not found AMF context");
        return;
    }

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_Cause);
    if (ie)
        m_logger->err("Error indication received. Cause: %s", ngap_utils::CauseToString(ie->Cause).c_str());
    else
        m_logger->err("Error indication received.");
}

void NgapTask::sendErrorIndication(int amfId, NgapCause cause, int ueId)
{
    auto ieCause = asn::New<ASN_NGAP_ErrorIndicationIEs>();
    ieCause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
    ieCause->criticality = ASN_NGAP_Criticality_ignore;
    ieCause->value.present = ASN_NGAP_ErrorIndicationIEs__value_PR_Cause;
    ngap_utils::ToCauseAsn_Ref(cause, ieCause->value.choice.Cause);

    m_logger->warn("Sending an error indication with cause: %s",
                   ngap_utils::CauseToString(ieCause->value.choice.Cause).c_str());

    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_ErrorIndication>({ieCause});

    if (ueId > 0)
        sendNgapUeAssociated(ueId, pdu);
    else
        sendNgapNonUe(amfId, pdu);
}

void NgapTask::receiveAmfConfigurationUpdate(int amfId, int generation, uint16_t stream,
                                              ASN_NGAP_AMFConfigurationUpdate *msg)
{
    m_logger->debug("AMF configuration update received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // A procedure on a non-UE association is owned by the current READY attempt on stream 0. A late/stale generation
    // or a frame delivered despite ignoreStreamIds must not mutate the replacement association's configuration.
    if (stream != 0)
    {
        m_logger->warn("Ignoring AMF configuration update on stream %u for AMF[%d]", stream, amfId);
        return;
    }
    if (generation == 0 || generation != amf->generation || amf->state != EAmfState::CONNECTED || !amf->ngapReady)
    {
        m_logger->warn("Ignoring AMF configuration update for AMF[%d] generation %d (current %d, state %d, ready %d)",
                       amfId, generation, amf->generation, static_cast<int>(amf->state), amf->ngapReady);
        return;
    }

    auto sendFailure = [&](NgapCause cause, const std::optional<NgapConfigNotice> &notice = std::nullopt) {
        auto *ieCause = asn::New<ASN_NGAP_AMFConfigurationUpdateFailureIEs>();
        ieCause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
        ieCause->criticality = ASN_NGAP_Criticality_ignore;
        ieCause->value.present = ASN_NGAP_AMFConfigurationUpdateFailureIEs__value_PR_Cause;
        ngap_utils::ToCauseAsn_Ref(cause, ieCause->value.choice.Cause);

        std::vector<ASN_NGAP_AMFConfigurationUpdateFailureIEs *> failureIes{ieCause};
        if (notice)
            failureIes.push_back(MakeFailureDiagnosticsIe(*notice));
        auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_AMFConfigurationUpdateFailure>(failureIes);
        NgapPreparedNonUe prepared;
        if (!prepareNgapNonUeAttempt(amfId, pdu, prepared))
        {
            m_logger->err("AMF configuration update Failure could not be encoded; no response queued");
            return;
        }
        if (!enqueuePreparedNgapNonUeAttempt(amfId, std::move(prepared), generation))
            m_logger->err("AMF configuration update Failure was not accepted by the SCTP task queue");
    };

    NgapAmfConfigSnapshot staged;
    NgapCause cause = NgapCause::Protocol_unspecified;
    const char *reason = nullptr;
    std::vector<NgapConfigNotice> notices;
    std::optional<NgapConfigNotice> failureNotice;
    if (!stageAmfConfigurationUpdate(*amf, msg, staged, cause, reason, notices, failureNotice))
    {
        m_logger->err("Rejecting AMF configuration update generation=%d: %s", generation,
                      reason != nullptr ? reason : "invalid request");
        sendFailure(cause, failureNotice);
        return;
    }

    // A metadata-only ACK has no mandatory or result-list IEs: TNL result lists stay absent, and Criticality
    // Diagnostics is included only when an ignore-and-notify IE/extension was actually ignored. Validate/encode the
    // response before publishing the staged values.
    std::vector<ASN_NGAP_AMFConfigurationUpdateAcknowledgeIEs *> ackIes;
    if (!notices.empty())
        ackIes.push_back(MakeAckDiagnosticsIe(notices));
    auto *ackPdu = asn::ngap::NewMessagePdu<ASN_NGAP_AMFConfigurationUpdateAcknowledge>(ackIes);
    NgapPreparedNonUe preparedAck;
    if (!prepareNgapNonUeAttempt(amfId, ackPdu, preparedAck))
    {
        m_logger->err("AMF configuration update ACK could not be prepared; keeping previous metadata");
        sendFailure(NgapCause::Protocol_unspecified);
        return;
    }

    if (!publishAmfConfigUpdate(amfId, generation, std::move(staged), std::move(preparedAck)))
    {
        m_logger->err("AMF configuration update response was not queued; rolled back metadata for AMF[%d] generation=%d",
                      amfId, generation);
        return;
    }

    m_logger->info("AMF configuration update accepted for AMF[%d] generation=%d name=%s capacity=%lld guami=%zu plmn=%zu",
                   amfId, generation, amf->amfName.c_str(), static_cast<long long>(amf->relativeCapacity),
                   amf->servedGuamiList.size(), amf->plmnSupportList.size());
}

bool NgapTask::clearAmfOverloadPolicy(int amfId, const char *reason)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr || amf->overloadInfo.kind == EOverloadPolicyKind::NONE)
        return false;
    const auto old = amf->overloadInfo;
    amf->overloadInfo = {};
    m_logger->info("AMF overload policy cleared owner=%d generation=%d previous_revision=%llu action=%s reason=%s",
                   old.ownerAmfId, old.generation, static_cast<unsigned long long>(old.revision),
                   OverloadActionName(old.indication.action), reason);
    return true;
}

OverloadAdmissionPolicy NgapTask::computeOverloadAdmissionPolicy() const
{
    OverloadAdmissionPolicy snapshot{};
    snapshot.revision = m_overloadRevision;

    int readyCount = 0;
    NgapAmfContext *soleReady = nullptr;
    bool anyPolicy = false;
    for (const auto &entry : m_amfCtx)
    {
        auto *amf = entry.second;
        if (amf == nullptr)
            continue;
        if (amf->overloadInfo.kind != EOverloadPolicyKind::NONE)
            anyPolicy = true;
        if (amf->state == EAmfState::CONNECTED && amf->ngapReady && amf->generation != 0)
        {
            ++readyCount;
            soleReady = amf;
        }
    }

    if (readyCount == 1 && soleReady != nullptr &&
        soleReady->overloadInfo.kind == EOverloadPolicyKind::SUPPORTED_AMF_WIDE)
    {
        snapshot.enforce = true;
        snapshot.ownerAmfId = soleReady->ctxId;
        snapshot.generation = soleReady->generation;
        snapshot.action = soleReady->overloadInfo.indication.action;
        snapshot.reason = EOverloadPolicyReason::SINGLE_READY_SUPPORTED;
    }
    else if (readyCount == 1 && soleReady != nullptr &&
             soleReady->overloadInfo.kind == EOverloadPolicyKind::UNSUPPORTED)
    {
        snapshot.ownerAmfId = soleReady->ctxId;
        snapshot.generation = soleReady->generation;
        snapshot.reason = EOverloadPolicyReason::SINGLE_READY_UNSUPPORTED;
    }
    else if (readyCount > 1 && anyPolicy)
    {
        snapshot.reason = EOverloadPolicyReason::MULTIPLE_READY_AMFS;
    }
    return snapshot;
}

void NgapTask::publishOverloadPolicy(const char *trigger)
{
    auto snapshot = computeOverloadAdmissionPolicy();
    m_overloadPublished = snapshot;

    m_logger->info("NR AMF overload policy revision=%llu owner=%d generation=%d enforce=%d action=%s reason=%s "
                   "trigger=%s",
                   static_cast<unsigned long long>(snapshot.revision), snapshot.ownerAmfId, snapshot.generation,
                   snapshot.enforce ? 1 : 0, OverloadActionName(snapshot.action),
                   OverloadPolicyReasonName(snapshot.reason), trigger);

    if (m_base->rrcTask != nullptr)
    {
        auto w = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AMF_OVERLOAD_POLICY);
        w->overloadPolicy = snapshot;
        m_base->rrcTask->push(std::move(w));
    }
}

void NgapTask::refreshOverloadPolicyPublication(const char *trigger)
{
    auto candidate = computeOverloadAdmissionPolicy();
    const auto &old = m_overloadPublished;
    const bool sameMeaning = candidate.enforce == old.enforce && candidate.ownerAmfId == old.ownerAmfId &&
                             candidate.generation == old.generation && candidate.action == old.action &&
                             candidate.reason == old.reason;
    if (sameMeaning)
        return;
    ++m_overloadRevision;
    publishOverloadPolicy(trigger);
}

bool NgapTask::overloadRejectsNewAccess(const NgapAmfContext &amf, int64_t cause) const
{
    if (!m_overloadPublished.enforce)
        return false;
    if (m_overloadPublished.ownerAmfId != amf.ctxId || m_overloadPublished.generation != amf.generation)
        return false;
    if (amf.state != EAmfState::CONNECTED || !amf.ngapReady || amf.generation == 0 ||
        amf.overloadInfo.kind != EOverloadPolicyKind::SUPPORTED_AMF_WIDE ||
        amf.overloadInfo.generation != amf.generation)
        return false;
    return EvaluateOverloadAdmission(m_overloadPublished, cause) == EOverloadAccessDecision::REJECT_RRC_ESTABLISHMENT;
}

void NgapTask::receiveOverloadStart(int amfId, int generation, uint16_t stream, ASN_NGAP_OverloadStart *msg)
{
    m_logger->debug("AMF overload start received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    if (stream != 0)
    {
        m_logger->warn("AMF overload start ignored owner=%d generation=%d stream=%u reason=non-ue-stream-not-zero", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }
    if (generation == 0 || generation != amf->generation)
    {
        m_logger->debug("AMF overload start ignored owner=%d generation=%d current=%d reason=stale-generation", amfId,
                        generation, amf->generation);
        return;
    }
    if (amf->state != EAmfState::CONNECTED || !amf->ngapReady)
    {
        m_logger->warn("AMF overload start ignored owner=%d generation=%d stream=%u reason=not-ready", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }

    OverloadInfo info{};
    info.status = EOverloadStatus::OVERLOADED;
    bool actionKnown = false;

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMFOverloadResponse);
    if (ie && ie->OverloadResponse.present == ASN_NGAP_OverloadResponse_PR_overloadAction)
    {
        info.actionPresent = true;
        switch (ie->OverloadResponse.choice.overloadAction)
        {
        case ASN_NGAP_OverloadAction_reject_non_emergency_mo_dt:
            info.indication.action = EOverloadAction::REJECT_NON_EMERGENCY_MO_DATA;
            actionKnown = true;
            break;
        case ASN_NGAP_OverloadAction_reject_rrc_cr_signalling:
            info.indication.action = EOverloadAction::REJECT_SIGNALLING;
            actionKnown = true;
            break;
        case ASN_NGAP_OverloadAction_permit_emergency_sessions_and_mobile_terminated_services_only:
            info.indication.action = EOverloadAction::ONLY_EMERGENCY_AND_MT;
            actionKnown = true;
            break;
        case ASN_NGAP_OverloadAction_permit_high_priority_sessions_and_mobile_terminated_services_only:
            info.indication.action = EOverloadAction::ONLY_HIGH_PRI_AND_MT;
            actionKnown = true;
            break;
        default:
            m_logger->warn("AMF overload action [%d] could not understand",
                           static_cast<int>(ie->OverloadResponse.choice.overloadAction));
            break;
        }
    }

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMFTrafficLoadReductionIndication);
    if (ie)
    {
        info.hasLoadReduction = true;
        info.indication.loadReductionPerc = static_cast<int>(ie->TrafficLoadReductionIndication);
    }

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_OverloadStartNSSAIList);
    if (ie)
        info.hasNssaiList = true;

    // The four AMF-wide action-only shapes are implemented. Missing/unknown action, a percentage, or a slice list is
    // a valid replacement that stores no enforceable action (never stale previous policy, never reject-all).
    const bool supported = info.actionPresent && actionKnown && !info.hasLoadReduction && !info.hasNssaiList;
    info.kind = supported ? EOverloadPolicyKind::SUPPORTED_AMF_WIDE : EOverloadPolicyKind::UNSUPPORTED;
    info.supported = supported;
    info.ownerAmfId = amf->ctxId;
    info.generation = amf->generation;
    info.revision = ++m_overloadRevision;
    amf->overloadInfo = std::move(info);

    publishOverloadPolicy("overload-start");
    m_logger->info("AMF overload start accepted owner=%d generation=%d revision=%llu stream=%u action=%s "
                   "action_present=%d supported=%d has_load_reduction=%d load_reduction_perc=%d has_nssai_list=%d "
                   "kind=%s",
                   amf->ctxId, amf->generation, static_cast<unsigned long long>(amf->overloadInfo.revision),
                   static_cast<unsigned>(stream), OverloadActionName(amf->overloadInfo.indication.action),
                   amf->overloadInfo.actionPresent ? 1 : 0, amf->overloadInfo.supported ? 1 : 0,
                   amf->overloadInfo.hasLoadReduction ? 1 : 0, amf->overloadInfo.indication.loadReductionPerc,
                   amf->overloadInfo.hasNssaiList ? 1 : 0, OverloadPolicyKindName(amf->overloadInfo.kind));
}

void NgapTask::receiveOverloadStop(int amfId, int generation, uint16_t stream, ASN_NGAP_OverloadStop *msg)
{
    (void)msg;
    m_logger->debug("AMF overload stop received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    if (stream != 0)
    {
        m_logger->warn("AMF overload stop ignored owner=%d generation=%d stream=%u reason=non-ue-stream-not-zero", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }
    if (generation == 0 || generation != amf->generation)
    {
        m_logger->debug("AMF overload stop ignored owner=%d generation=%d current=%d reason=stale-generation", amfId,
                        generation, amf->generation);
        return;
    }
    if (amf->state != EAmfState::CONNECTED || !amf->ngapReady)
    {
        m_logger->warn("AMF overload stop ignored owner=%d generation=%d stream=%u reason=not-ready", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }
    if (amf->overloadInfo.kind == EOverloadPolicyKind::NONE)
    {
        m_logger->info("AMF overload stop idempotent owner=%d generation=%d revision=%llu reason=no-active-policy",
                       amfId, generation, static_cast<unsigned long long>(m_overloadRevision));
        return;
    }

    const auto old = amf->overloadInfo;
    clearAmfOverloadPolicy(amfId, "overload-stop");
    ++m_overloadRevision;
    publishOverloadPolicy("overload-stop");
    m_logger->info("AMF overload stop cleared owner=%d generation=%d previous_revision=%llu revision=%llu stream=%u "
                   "previous_action=%s",
                   amfId, generation, static_cast<unsigned long long>(old.revision),
                   static_cast<unsigned long long>(m_overloadRevision), static_cast<unsigned>(stream),
                   OverloadActionName(old.indication.action));
}

} // namespace nr::gnb