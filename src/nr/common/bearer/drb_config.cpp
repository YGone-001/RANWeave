#include "drb_config.hpp"

#include <array>
#include <asn/rrc/ASN_RRC_CellGroupConfig.h>
#include <asn/rrc/ASN_RRC_DRB-ToAddMod.h>
#include <asn/rrc/ASN_RRC_DRB-ToAddModList.h>
#include <asn/rrc/ASN_RRC_DRB-ToReleaseList.h>
#include <asn/rrc/ASN_RRC_LogicalChannelConfig.h>
#include <asn/rrc/ASN_RRC_PDCP-Config.h>
#include <asn/rrc/ASN_RRC_RLC-BearerConfig.h>
#include <asn/rrc/ASN_RRC_RLC-Config.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-v1530-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfigurationComplete.h>
#include <asn/rrc/ASN_RRC_RRCReconfigurationComplete-IEs.h>
#include <asn/rrc/ASN_RRC_RadioBearerConfig.h>
#include <asn/rrc/ASN_RRC_SDAP-Config.h>
#include <lib/rrc/encode.hpp>

namespace nr::bearer
{
namespace
{

template <typename T>
void Set(T *&field, long value)
{
    field = asn::NewFor(field);
    *field = value;
}

bool Supports(const DataConfig &config)
{
    if (config.flowUpdate)
        return config.tid >= 0 && config.tid <= 3 && config.flowUpdate->valid() && config.add.empty() &&
               config.release.empty() && config.releaseChannels.empty() && config.nas.size() == 1;
    if (config.releaseChannels.size() != config.release.size() || config.tid < 0 || config.tid > 3 ||
        config.add.empty() == config.release.empty() ||
        config.add.size() > 15 || config.release.size() > 15 || config.nas.size() > 15)
        return false;
    std::set<int> sessions, bearers, channels;
    for (const auto &m : config.add)
        if (!m.valid() || m.additionalFlow || !sessions.insert(m.session).second || !bearers.insert(m.bearer).second ||
            !channels.insert(m.channel).second)
            return false;
    for (auto channel : config.releaseChannels)
        if (channel < 4 || channel > 32 || !channels.insert(channel).second)
            return false;
    for (auto id : config.release)
        if (!id || id > 32 || !bearers.insert(id).second)
            return false;
    return true;
}

ASN_RRC_DRB_ToAddMod *BuildSdap(FlowUpdate update)
{
    auto *drb = asn::New<ASN_RRC_DRB_ToAddMod>();
    drb->drb_Identity = update.bearer;
    auto &association = drb->cnAssociation;
    association = asn::NewFor(association);
    association->present = ASN_RRC_DRB_ToAddMod__cnAssociation_PR_sdap_Config;
    auto &sdap = association->choice.sdap_Config;
    sdap = asn::NewFor(sdap);
    sdap->pdu_Session = update.session;
    sdap->defaultDRB = true;
    auto *qfi = asn::New<ASN_RRC_QFI_t>();
    if (update.add)
    {
        *qfi = update.add;
        sdap->mappedQoS_FlowsToAdd = asn::NewFor(sdap->mappedQoS_FlowsToAdd);
        asn::SequenceAdd(*sdap->mappedQoS_FlowsToAdd, qfi);
    }
    else
    {
        *qfi = update.release;
        sdap->mappedQoS_FlowsToRelease = asn::NewFor(sdap->mappedQoS_FlowsToRelease);
        asn::SequenceAdd(*sdap->mappedQoS_FlowsToRelease, qfi);
    }
    return drb;
}

ASN_RRC_DRB_ToAddMod *BuildRadio(sdap::Mapping map)
{
    auto *drb = BuildSdap({map.session, map.bearer, map.flow, 0});
    auto &pdcp = drb->pdcp_Config;
    pdcp = asn::NewFor(pdcp);
    pdcp->drb = asn::NewFor(pdcp->drb);
    Set(pdcp->drb->discardTimer, ASN_RRC_PDCP_Config__drb__discardTimer_infinity);
    Set(pdcp->drb->pdcp_SN_SizeUL, ASN_RRC_PDCP_Config__drb__pdcp_SN_SizeUL_len12bits);
    Set(pdcp->drb->pdcp_SN_SizeDL, ASN_RRC_PDCP_Config__drb__pdcp_SN_SizeDL_len12bits);
    pdcp->drb->headerCompression.present = ASN_RRC_PDCP_Config__drb__headerCompression_PR_notUsed;
    Set(pdcp->drb->integrityProtection, 0);
    Set(pdcp->t_Reordering, ASN_RRC_PDCP_Config__t_Reordering_ms100);
    return drb;
}

ASN_RRC_RLC_BearerConfig *BuildChannel(sdap::Mapping map)
{
    auto *entry = asn::New<ASN_RRC_RLC_BearerConfig>();
    entry->logicalChannelIdentity = map.channel;
    entry->servedRadioBearer = asn::NewFor(entry->servedRadioBearer);
    entry->servedRadioBearer->present = ASN_RRC_RLC_BearerConfig__servedRadioBearer_PR_drb_Identity;
    entry->servedRadioBearer->choice.drb_Identity = map.bearer;
    auto &rlc = entry->rlc_Config;
    rlc = asn::NewFor(rlc);
    rlc->present = ASN_RRC_RLC_Config_PR_am;
    auto &am = rlc->choice.am;
    am = asn::NewFor(am);
    auto &ul = am->ul_AM_RLC;
    auto &dl = am->dl_AM_RLC;
    Set(ul.sn_FieldLength, ASN_RRC_SN_FieldLengthAM_size12);
    Set(dl.sn_FieldLength, ASN_RRC_SN_FieldLengthAM_size12);
    ul.t_PollRetransmit = ASN_RRC_T_PollRetransmit_ms45;
    ul.pollPDU = ASN_RRC_PollPDU_infinity;
    ul.pollByte = ASN_RRC_PollByte_infinity;
    ul.maxRetxThreshold = ASN_RRC_UL_AM_RLC__maxRetxThreshold_t8;
    dl.t_Reassembly = ASN_RRC_T_Reassembly_ms35;
    dl.t_StatusProhibit = ASN_RRC_T_StatusProhibit_ms0;
    auto &mac = entry->mac_LogicalChannelConfig;
    mac = asn::NewFor(mac);
    auto &params = mac->ul_SpecificParameters;
    params = asn::NewFor(params);
    params->priority = 4;
    params->prioritisedBitRate = ASN_RRC_LogicalChannelConfig__ul_SpecificParameters__prioritisedBitRate_infinity;
    params->bucketSizeDuration = ASN_RRC_LogicalChannelConfig__ul_SpecificParameters__bucketSizeDuration_ms100;
    Set(params->logicalChannelGroup, 0);
    return entry;
}

template <typename T>
bool Field(const T *field, long expected)
{
    return field && *field == expected;
}

bool ValidPdcp(const ASN_RRC_PDCP_Config *pdcp)
{
    if (!pdcp || !pdcp->drb || pdcp->ext1 || pdcp->moreThanOneRLC ||
        !Field(pdcp->t_Reordering, ASN_RRC_PDCP_Config__t_Reordering_ms100))
        return false;
    const auto &drb = *pdcp->drb;
    return Field(drb.pdcp_SN_SizeUL, ASN_RRC_PDCP_Config__drb__pdcp_SN_SizeUL_len12bits) &&
           Field(drb.pdcp_SN_SizeDL, ASN_RRC_PDCP_Config__drb__pdcp_SN_SizeDL_len12bits) &&
           Field(drb.discardTimer, ASN_RRC_PDCP_Config__drb__discardTimer_infinity) &&
           Field(drb.integrityProtection, 0) && !drb.statusReportRequired && !drb.outOfOrderDelivery &&
           drb.headerCompression.present == ASN_RRC_PDCP_Config__drb__headerCompression_PR_notUsed;
}

bool ValidChannel(const ASN_RRC_RLC_BearerConfig &entry)
{
    const auto *rlc = entry.rlc_Config;
    if (!rlc || rlc->present != ASN_RRC_RLC_Config_PR_am || !rlc->choice.am || entry.reestablishRLC ||
        !entry.servedRadioBearer ||
        entry.servedRadioBearer->present != ASN_RRC_RLC_BearerConfig__servedRadioBearer_PR_drb_Identity ||
        !entry.mac_LogicalChannelConfig || !entry.mac_LogicalChannelConfig->ul_SpecificParameters)
        return false;
    const auto &ul = rlc->choice.am->ul_AM_RLC;
    const auto &dl = rlc->choice.am->dl_AM_RLC;
    const auto &mac = *entry.mac_LogicalChannelConfig->ul_SpecificParameters;
    return Field(ul.sn_FieldLength, ASN_RRC_SN_FieldLengthAM_size12) &&
           Field(dl.sn_FieldLength, ASN_RRC_SN_FieldLengthAM_size12) &&
           ul.t_PollRetransmit == ASN_RRC_T_PollRetransmit_ms45 && ul.pollPDU == ASN_RRC_PollPDU_infinity &&
           ul.pollByte == ASN_RRC_PollByte_infinity && ul.maxRetxThreshold == ASN_RRC_UL_AM_RLC__maxRetxThreshold_t8 &&
           dl.t_Reassembly == ASN_RRC_T_Reassembly_ms35 && dl.t_StatusProhibit == ASN_RRC_T_StatusProhibit_ms0 &&
           mac.priority == 4 && Field(mac.logicalChannelGroup, 0) &&
           mac.prioritisedBitRate == ASN_RRC_LogicalChannelConfig__ul_SpecificParameters__prioritisedBitRate_infinity &&
           mac.bucketSizeDuration == ASN_RRC_LogicalChannelConfig__ul_SpecificParameters__bucketSizeDuration_ms100 &&
           !mac.allowedServingCells && !mac.allowedSCS_List && !mac.maxPUSCH_Duration &&
           !mac.configuredGrantType1Allowed && !mac.schedulingRequestID &&
           !mac.logicalChannelSR_Mask && !mac.logicalChannelSR_DelayTimerApplied;
}

} // namespace

OctetString EncodeDataConfig(const DataConfig &config)
{
    if (!Supports(config))
        return {};
    auto pdu = asn::WrapUnique(asn::New<ASN_RRC_DL_DCCH_Message>(), asn_DEF_ASN_RRC_DL_DCCH_Message);
    pdu->message.present = ASN_RRC_DL_DCCH_MessageType_PR_c1;
    auto &c1 = pdu->message.choice.c1;
    c1 = asn::NewFor(c1);
    c1->present = ASN_RRC_DL_DCCH_MessageType__c1_PR_rrcReconfiguration;
    auto &msg = c1->choice.rrcReconfiguration;
    msg = asn::NewFor(msg);
    msg->rrc_TransactionIdentifier = config.tid;
    msg->criticalExtensions.present = ASN_RRC_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto &ies = msg->criticalExtensions.choice.rrcReconfiguration;
    ies = asn::NewFor(ies);
    auto &radio = ies->radioBearerConfig;
    radio = asn::NewFor(radio);
    auto group = asn::WrapUnique(asn::New<ASN_RRC_CellGroupConfig>(), asn_DEF_ASN_RRC_CellGroupConfig);
    if (config.flowUpdate)
    {
        radio->drb_ToAddModList = asn::NewFor(radio->drb_ToAddModList);
        asn::SequenceAdd(*radio->drb_ToAddModList, BuildSdap(*config.flowUpdate));
    }
    else if (!config.add.empty())
    {
        radio->drb_ToAddModList = asn::NewFor(radio->drb_ToAddModList);
        group->rlc_BearerToAddModList = asn::NewFor(group->rlc_BearerToAddModList);
        for (auto map : config.add)
        {
            asn::SequenceAdd(*radio->drb_ToAddModList, BuildRadio(map));
            asn::SequenceAdd(*group->rlc_BearerToAddModList, BuildChannel(map));
        }
    }
    else
    {
        radio->drb_ToReleaseList = asn::NewFor(radio->drb_ToReleaseList);
        for (auto id : config.release)
        {
            auto *entry = asn::New<ASN_RRC_DRB_Identity_t>();
            *entry = id;
            asn::SequenceAdd(*radio->drb_ToReleaseList, entry);
        }
        group->rlc_BearerToReleaseList = asn::NewFor(group->rlc_BearerToReleaseList);
        for (auto channel : config.releaseChannels)
        {
            auto *entry = asn::New<ASN_RRC_LogicalChannelIdentity_t>();
            *entry = channel;
            asn::SequenceAdd(*group->rlc_BearerToReleaseList, entry);
        }
    }
    ies->nonCriticalExtension = asn::NewFor(ies->nonCriticalExtension);
    if (!config.flowUpdate)
    {
        auto encoded = rrc::encode::EncodeS(asn_DEF_ASN_RRC_CellGroupConfig, group.get());
        if (!encoded.length())
            return {};
        ies->nonCriticalExtension->masterCellGroup = asn::New<OCTET_STRING_t>();
        asn::SetOctetString(*ies->nonCriticalExtension->masterCellGroup, encoded);
    }

    if (!config.nas.empty())
    {
        auto &nas = ies->nonCriticalExtension->dedicatedNAS_MessageList;
        nas = asn::NewFor(nas);
        for (const auto &p : config.nas)
        {
            auto *entry = asn::New<ASN_RRC_DedicatedNAS_Message_t>();
            asn::SetOctetString(*entry, p);
            asn::SequenceAdd(*nas, entry);
        }
    }
    return rrc::encode::EncodeS(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu.get());
}

std::optional<DataConfig> DecodeDataConfig(const ASN_RRC_RRCReconfiguration &msg)
{
    if (msg.criticalExtensions.present != ASN_RRC_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration)
        return std::nullopt;
    const auto *ies = msg.criticalExtensions.choice.rrcReconfiguration;
    if (!ies || !ies->radioBearerConfig || ies->secondaryCellGroup || ies->measConfig || ies->lateNonCriticalExtension)
        return std::nullopt;
    const auto &radio = *ies->radioBearerConfig;
    if (radio.securityConfig || radio.srb_ToAddModList || radio.srb3_ToRelease ||
        static_cast<bool>(radio.drb_ToAddModList) == static_cast<bool>(radio.drb_ToReleaseList))
        return std::nullopt;
    DataConfig result{};
    result.tid = static_cast<int>(msg.rrc_TransactionIdentifier);
    const auto *ext = ies->nonCriticalExtension;
    if (ext && (ext->fullConfig || ext->masterKeyUpdate || ext->dedicatedSIB1_Delivery ||
                ext->dedicatedSystemInformationDelivery || ext->otherConfig || ext->nonCriticalExtension))
        return std::nullopt;
    if (ext && ext->dedicatedNAS_MessageList)
    {
        const auto &list = ext->dedicatedNAS_MessageList->list;
        if (list.count > 15)
            return std::nullopt;
        for (int i = 0; i < list.count; ++i)
            result.nas.push_back(asn::GetOctetString(*list.array[i]));
    }
    if (!ext || !ext->masterCellGroup)
    {
        if (!radio.drb_ToAddModList || radio.drb_ToAddModList->list.count != 1)
            return std::nullopt;
        const auto *drb = radio.drb_ToAddModList->list.array[0];
        if (!drb || drb->pdcp_Config || drb->recoverPDCP || drb->reestablishPDCP || !drb->cnAssociation ||
            drb->cnAssociation->present != ASN_RRC_DRB_ToAddMod__cnAssociation_PR_sdap_Config)
            return std::nullopt;
        const auto *config = drb->cnAssociation->choice.sdap_Config;
        if (!config || !config->defaultDRB || config->sdap_HeaderUL || config->sdap_HeaderDL)
            return std::nullopt;
        const auto *add = config->mappedQoS_FlowsToAdd;
        const auto *release = config->mappedQoS_FlowsToRelease;
        if (static_cast<bool>(add) == static_cast<bool>(release) ||
            (add && add->list.count != 1) || (release && release->list.count != 1))
            return std::nullopt;
        result.flowUpdate = FlowUpdate{static_cast<uint8_t>(config->pdu_Session), static_cast<uint8_t>(drb->drb_Identity),
            static_cast<uint8_t>(add ? *add->list.array[0] : 0),
            static_cast<uint8_t>(release ? *release->list.array[0] : 0)};
        return Supports(result) ? std::optional<DataConfig>(std::move(result)) : std::nullopt;
    }
    auto group = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_CellGroupConfig>(
        asn_DEF_ASN_RRC_CellGroupConfig, *ext->masterCellGroup), asn_DEF_ASN_RRC_CellGroupConfig);
    if (!group || group->cellGroupId != 0 || group->mac_CellGroupConfig || group->physicalCellGroupConfig ||
        group->spCellConfig || group->sCellToAddModList || group->sCellToReleaseList)
        return std::nullopt;
    if (radio.drb_ToReleaseList)
    {
        const auto &list = radio.drb_ToReleaseList->list;
        if (!group->rlc_BearerToReleaseList || group->rlc_BearerToAddModList || list.count > 15 ||
            group->rlc_BearerToReleaseList->list.count != list.count)
            return std::nullopt;
        const auto &channels = group->rlc_BearerToReleaseList->list;
        for (int i = 0; i < list.count; ++i)
        {
            result.release.push_back(static_cast<uint8_t>(*list.array[i]));
            result.releaseChannels.push_back(static_cast<uint8_t>(*channels.array[i]));
        }
    }
    else
    {
        const auto &list = radio.drb_ToAddModList->list;
        if (!group->rlc_BearerToAddModList || group->rlc_BearerToReleaseList || list.count > 15 ||
            group->rlc_BearerToAddModList->list.count != list.count)
            return std::nullopt;
        std::map<int, uint8_t> channels;
        const auto &rlcs = group->rlc_BearerToAddModList->list;
        for (int i = 0; i < rlcs.count; ++i)
        {
            const auto *entry = rlcs.array[i];
            if (!entry || !ValidChannel(*entry) ||
                !channels.emplace(entry->servedRadioBearer->choice.drb_Identity, entry->logicalChannelIdentity).second)
                return std::nullopt;
        }
        for (int i = 0; i < list.count; ++i)
        {
            const auto *drb = list.array[i];
            if (!drb || !ValidPdcp(drb->pdcp_Config) || !drb->cnAssociation || drb->recoverPDCP || drb->reestablishPDCP ||
                drb->cnAssociation->present != ASN_RRC_DRB_ToAddMod__cnAssociation_PR_sdap_Config)
                return std::nullopt;
            const auto *sdap = drb->cnAssociation->choice.sdap_Config;
            const auto channel = channels.find(drb->drb_Identity);
            if (!sdap || !sdap->defaultDRB || sdap->sdap_HeaderUL || sdap->sdap_HeaderDL ||
                !sdap->mappedQoS_FlowsToAdd || sdap->mappedQoS_FlowsToAdd->list.count != 1 ||
                sdap->mappedQoS_FlowsToRelease || channel == channels.end())
                return std::nullopt;
            result.add.push_back({static_cast<uint8_t>(sdap->pdu_Session),
                                  static_cast<uint8_t>(*sdap->mappedQoS_FlowsToAdd->list.array[0]),
                                  static_cast<uint8_t>(drb->drb_Identity), channel->second});
        }
    }
    return Supports(result) ? std::optional<DataConfig>(std::move(result)) : std::nullopt;
}

OctetString EncodeDataConfigComplete(int tid)
{
    if (tid < 0 || tid > 3)
        return {};
    auto pdu = asn::WrapUnique(asn::New<ASN_RRC_UL_DCCH_Message>(), asn_DEF_ASN_RRC_UL_DCCH_Message);
    pdu->message.present = ASN_RRC_UL_DCCH_MessageType_PR_c1;
    auto &c1 = pdu->message.choice.c1;
    c1 = asn::NewFor(c1);
    c1->present = ASN_RRC_UL_DCCH_MessageType__c1_PR_rrcReconfigurationComplete;
    auto &msg = c1->choice.rrcReconfigurationComplete;
    msg = asn::NewFor(msg);
    msg->rrc_TransactionIdentifier = tid;
    msg->criticalExtensions.present = ASN_RRC_RRCReconfigurationComplete__criticalExtensions_PR_rrcReconfigurationComplete;
    auto &ies = msg->criticalExtensions.choice.rrcReconfigurationComplete;
    ies = asn::NewFor(ies);
    return rrc::encode::EncodeS(asn_DEF_ASN_RRC_UL_DCCH_Message, pdu.get());
}

bool ValidDataConfigComplete(const ASN_RRC_RRCReconfigurationComplete &msg)
{
    const auto *ies = msg.criticalExtensions.present ==
                              ASN_RRC_RRCReconfigurationComplete__criticalExtensions_PR_rrcReconfigurationComplete
                          ? msg.criticalExtensions.choice.rrcReconfigurationComplete : nullptr;
    return ies && !ies->lateNonCriticalExtension && !ies->nonCriticalExtension;
}

} // namespace nr::bearer
