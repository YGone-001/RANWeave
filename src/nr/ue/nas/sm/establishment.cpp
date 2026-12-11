#include "sm.hpp"
#include <algorithm>
#include <lib/nas/proto_conf.hpp>
#include <lib/nas/utils.hpp>
#include <nr/ue/app/task.hpp>
#include <nr/ue/nas/mm/mm.hpp>

namespace nr::ue
{

static nas::IE5gSmCapability MakeSmCapability()
{
    nas::IE5gSmCapability cap{};
    cap.rqos = nas::EReflectiveQoS::NOT_SUPPORTED;
    cap.mh6pdu = nas::EMultiHomedIPv6PduSession::NOT_SUPPORTED;
    return cap;
}

static nas::IEIntegrityProtectionMaximumDataRate MakeIntegrityMaxRate(const IntegrityMaxDataRateConfig &config)
{
    nas::IEIntegrityProtectionMaximumDataRate res{};
    res.maxRateDownlink = nas::EMaximumDataRatePerUeForUserPlaneIntegrityProtectionForDownlink::SIXTY_FOUR_KBPS;
    res.maxRateUplink = nas::EMaximumDataRatePerUeForUserPlaneIntegrityProtectionForUplink::SIXTY_FOUR_KBPS;
    if (config.downlinkFull)
        res.maxRateDownlink = nas::EMaximumDataRatePerUeForUserPlaneIntegrityProtectionForDownlink::FULL_DATA_RATE;
    if (config.uplinkFull)
        res.maxRateUplink = nas::EMaximumDataRatePerUeForUserPlaneIntegrityProtectionForUplink::FULL_DATA_RATE;
    return res;
}

void NasSm::sendEstablishmentRequest(const SessionConfig &config)
{
    m_logger->debug("Sending PDU Session Establishment Request");

    /* Control the protocol state */
    if (m_mm->m_rmState != ERmState::RM_REGISTERED)
    {
        m_logger->err("PDU session establishment could not be triggered, UE is not registered");
        return;
    }

    if (m_mm->m_mmSubState == EMmSubState::MM_REGISTERED_NON_ALLOWED_SERVICE && !m_mm->hasEmergency() && !m_mm->isHighPriority())
    {
        m_logger->err("PDU session establishment could not be triggered, non allowed service condition");
        return;
    }

    /* Control the received config */
    if (!platform::ip::SessionFamilies(static_cast<unsigned>(config.type)) ||
        (!m_base->config->rlsFullBearer && config.type != nas::EPduSessionType::IPV4))
    {
        m_logger->err("PDU session type [%s] is not supported", nas::utils::EnumToString(config.type));
        return;
    }
    if (m_mm->m_rmState == ERmState::RM_REGISTERED && m_mm->m_registeredForEmergency && !config.isEmergency)
    {
        m_logger->err("Non-emergency PDU session cannot be requested, UE is registered for emergency only");
        return;
    }
    if (config.isEmergency && anyEmergencySession())
    {
        m_logger->err(
            "Emergency PDU session cannot be requested, another emergency session already established or establishing");
        return;
    }

    /* Allocate PSI */
    int psi = allocatePduSessionId();
    if (psi == 0)
        return;

    /* Allocate PTI */
    int pti = allocateProcedureTransactionId();
    if (pti == 0)
    {
        freePduSessionId(psi);
        return;
    }

    /* Set relevant fields of the PS description */
    auto &ps = m_pduSessions[psi];
    ps->psState = EPsState::ACTIVE_PENDING;
    ps->requestedType = config.type;
    ps->sessionType = config.type;
    ps->address = {};
    ps->apn = config.apn;
    ps->sNssai = config.sNssai;
    ps->isEmergency = config.isEmergency;
    ps->authorizedQoSRules = {};
    ps->sessionAmbr = {};
    ps->authorizedQoSFlowDescriptions = {};
    ps->pduAddress = {};
    ps->uplinkPending = false;

    /* Make PCO */
    nas::ProtocolConfigurationOptions opt{};
    opt.additionalParams.push_back(std::make_unique<nas::ProtocolConfigurationItem>(
        nas::EProtocolConfigId::CONT_ID_UP_IP_ADDRESS_ALLOCATION_VIA_NAS_SIGNALLING, true, OctetString::Empty()));
    opt.additionalParams.push_back(std::make_unique<nas::ProtocolConfigurationItem>(
        nas::EProtocolConfigId::CONT_ID_DOWN_DNS_SERVER_IPV4_ADDRESS, true, OctetString::Empty()));

    nas::IEExtendedProtocolConfigurationOptions iePco{};
    iePco.configurationProtocol = nas::EConfigurationProtocol::PPP;
    iePco.extension = true;
    iePco.options = opt.encode();

    /* Prepare the establishment request message */
    auto req = std::make_unique<nas::PduSessionEstablishmentRequest>();
    req->pti = pti;
    req->pduSessionId = psi;
    req->integrityProtectionMaximumDataRate = MakeIntegrityMaxRate(m_base->config->integrityMaxRate);
    req->pduSessionType = nas::IEPduSessionType{};
    req->pduSessionType->pduSessionType = config.type;
    req->sscMode = nas::IESscMode{};
    req->sscMode->sscMode = nas::ESscMode::SSC_MODE_1;
    req->extendedProtocolConfigurationOptions = std::move(iePco);
    req->smCapability = MakeSmCapability();

    /* Set relevant fields of the PT, and start T3580 */
    auto &pt = m_procedureTransactions[pti];
    pt.state = EPtState::PENDING;
    pt.timer = newTransactionTimer(3580);
    pt.message = std::move(req);
    pt.psi = psi;

    /* Send SM message */
    sendSmMessage(psi, *pt.message);
}

void NasSm::receiveEstablishmentAccept(const nas::PduSessionEstablishmentAccept &msg)
{
    m_logger->debug("PDU Session Establishment Accept received");

    if (!checkPtiAndPsi(msg))
        return;

    auto &pduSession = m_pduSessions[msg.pduSessionId];
    if (pduSession->psState != EPsState::ACTIVE_PENDING)
    {
        m_logger->err("PS establishment accept received without being requested");
        sendSmCause(nas::ESmCause::MESSAGE_TYPE_NOT_COMPATIBLE_WITH_THE_PROTOCOL_STATE, msg.pti, msg.pduSessionId);
        return;
    }

    const auto requested = platform::ip::SessionFamilies(static_cast<unsigned>(pduSession->requestedType));
    const auto negotiated = platform::ip::SessionFamilies(
        static_cast<unsigned>(msg.selectedPduSessionType.pduSessionType));
    if (!requested || !negotiated || !platform::ip::AllowsNegotiated(*requested, *negotiated) ||
        !msg.pduAddress || msg.pduAddress->sessionType != msg.selectedPduSessionType.pduSessionType)
    {
        m_logger->warn("NR NAS refused incompatible PDU session address type PSI=%d", msg.pduSessionId);
        return;
    }
    const auto &wire = msg.pduAddress->pduAddressInformation;
    const auto address = platform::ip::DecodeSessionAddress(*negotiated, wire.data(), wire.length());
    if (!address)
    {
        m_logger->warn("NR NAS refused invalid PDU session address PSI=%d", msg.pduSessionId);
        return;
    }

    if (m_base->config->rlsFullBearer)
    {
        if (!supportedSessionAmbr(msg.sessionAmbr))
        {
            m_logger->warn("NR NAS refused unsupported Session-AMBR PSI=%d", msg.pduSessionId);
            return;
        }
        const auto proposal = m_drbProposals.find(msg.pduSessionId);
        const auto flow = sdap::DefaultQfi(msg.authorizedQoSRules.data);
        if (proposal == m_drbProposals.end() || !flow || *flow != proposal->second.map.flow ||
            (msg.authorizedQoSFlowDescriptions &&
             (msg.authorizedQoSFlowDescriptions->list.size() != 1 ||
              msg.authorizedQoSFlowDescriptions->list.front().qfi != *flow)))
        {
            m_logger->warn("NR NAS rejected PDU session/DRB QFI mismatch PSI=%d", msg.pduSessionId);
            m_stagedAccepts.erase(msg.pduSessionId);
            return;
        }
        if (m_stagedAccepts.emplace(msg.pduSessionId, nas::utils::DeepCopyMsg(msg)).second)
            pduSession->address = *address;
        return;
    }
    pduSession->address = *address;
    finishEstablishment(msg);
}

void NasSm::finishEstablishment(const nas::PduSessionEstablishmentAccept &msg)
{
    freeProcedureTransactionId(msg.pti);
    auto &pduSession = m_pduSessions[msg.pduSessionId];

    if (msg.smCause.has_value())
    {
        m_logger->warn("SM cause received in PduSessionEstablishmentAccept [%s]",
                       nas::utils::EnumToString(msg.smCause->value));
    }

    pduSession->psState = EPsState::ACTIVE;
    if (m_base->config->rlsFullBearer)
        m_qosPolicies.insert_or_assign(msg.pduSessionId, QosPolicy{*sdap::QosRules::Establish(msg.authorizedQoSRules.data), {}});
    pduSession->authorizedQoSRules = nas::utils::DeepCopyIe(msg.authorizedQoSRules);
    pduSession->sessionAmbr = nas::utils::DeepCopyIe(msg.sessionAmbr);
    pduSession->sessionType = msg.selectedPduSessionType.pduSessionType;

    if (msg.authorizedQoSFlowDescriptions.has_value())
        pduSession->authorizedQoSFlowDescriptions = nas::utils::DeepCopyIe(*msg.authorizedQoSFlowDescriptions);
    else
        pduSession->authorizedQoSFlowDescriptions = {};

    if (msg.pduAddress.has_value())
        pduSession->pduAddress = nas::utils::DeepCopyIe(*msg.pduAddress);
    else
        pduSession->pduAddress = {};

    auto statusUpdate = std::make_unique<NmUeStatusUpdate>(NmUeStatusUpdate::SESSION_ESTABLISHMENT);
    // The application processes this after the NAS task can release and reuse the session.
    statusUpdate->psi = pduSession->psi;
    statusUpdate->sessionType = pduSession->sessionType;
    statusUpdate->apn = pduSession->apn;
    if (pduSession->pduAddress)
        statusUpdate->pduAddress = nas::utils::DeepCopyIe(*pduSession->pduAddress);
    m_base->appTask->push(std::move(statusUpdate));

    m_logger->info("PDU Session establishment is successful PSI[%d]", pduSession->psi);
}

void NasSm::receiveEstablishmentReject(const nas::PduSessionEstablishmentReject &msg)
{
    m_logger->err("PDU Session Establishment Reject received [%s]", nas::utils::EnumToString(msg.smCause.value));

    if (!checkPtiAndPsi(msg))
        return;

    freeProcedureTransactionId(msg.pti);

    auto &pduSession = m_pduSessions[msg.pduSessionId];

    if (pduSession->psState != EPsState::ACTIVE_PENDING)
    {
        m_logger->err("PS establishment reject received without being requested");
        sendSmCause(nas::ESmCause::MESSAGE_TYPE_NOT_COMPATIBLE_WITH_THE_PROTOCOL_STATE, msg.pti, msg.pduSessionId);
        return;
    }

    pduSession->psState = EPsState::INACTIVE;

    if (pduSession->isEmergency)
    {
        // This not much important and no need for now
        // TODO: inform the upper layers of the failure of the procedure
    }
}

} // namespace nr::ue