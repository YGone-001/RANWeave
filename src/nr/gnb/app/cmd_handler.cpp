#include "cmd_handler.hpp"

#include <nr/gnb/app/task.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <nr/gnb/rls/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <nr/gnb/sctp/task.hpp>
#include <utils/common.hpp>
#include <utils/printer.hpp>

#define PAUSE_CONFIRM_TIMEOUT 3000
#define PAUSE_POLLING 10

namespace nr::gnb
{

void GnbCmdHandler::sendResult(const InetAddress &address, const std::string &output)
{
    m_base->cliCallbackTask->push(std::make_unique<app::NwCliSendResponse>(address, output, false));
}

void GnbCmdHandler::sendError(const InetAddress &address, const std::string &output)
{
    m_base->cliCallbackTask->push(std::make_unique<app::NwCliSendResponse>(address, output, true));
}

void GnbCmdHandler::pauseTasks()
{
    m_base->gtpTask->requestPause();
    m_base->rlsTask->requestPause();
    m_base->ngapTask->requestPause();
    m_base->rrcTask->requestPause();
    m_base->sctpTask->requestPause();
}

void GnbCmdHandler::unpauseTasks()
{
    m_base->gtpTask->requestUnpause();
    m_base->rlsTask->requestUnpause();
    m_base->ngapTask->requestUnpause();
    m_base->rrcTask->requestUnpause();
    m_base->sctpTask->requestUnpause();
}

bool GnbCmdHandler::isAllPaused()
{
    if (!m_base->gtpTask->isPauseConfirmed())
        return false;
    if (!m_base->rlsTask->isPauseConfirmed())
        return false;
    if (!m_base->ngapTask->isPauseConfirmed())
        return false;
    if (!m_base->rrcTask->isPauseConfirmed())
        return false;
    if (!m_base->sctpTask->isPauseConfirmed())
        return false;
    return true;
}

void GnbCmdHandler::handleCmd(NmGnbCliCommand &msg)
{
    // gNB-initiated Full NG Reset (and its read-only status query) must NOT run under the pause-everything path and must
    // NOT block the app thread waiting for NGAP/RRC/GTP outcomes. Hand the request to the NGAP task's own FIFO; the NGAP
    // task validates it against live state, replies to the CLI from its single-threaded loop, and advances the operation
    // serially. This keeps NGAP state access single-threaded (no cross-task reads of live context here).
    if (msg.cmd && (msg.cmd->present == app::GnbCliCommand::GNB_FULL_RESET ||
                    msg.cmd->present == app::GnbCliCommand::GNB_PARTIAL_RESET ||
                    msg.cmd->present == app::GnbCliCommand::GNB_RESET_STATUS))
    {
        NmGnbNgapMgmt::PR request = NmGnbNgapMgmt::RESET_STATUS;
        if (msg.cmd->present == app::GnbCliCommand::GNB_FULL_RESET)
            request = NmGnbNgapMgmt::FULL_RESET_REQUEST;
        else if (msg.cmd->present == app::GnbCliCommand::GNB_PARTIAL_RESET)
            request = NmGnbNgapMgmt::PARTIAL_RESET_REQUEST;
        auto mgmt = std::make_unique<NmGnbNgapMgmt>(request);
        mgmt->amfId = msg.cmd->amfId;
        mgmt->ranUeNgapId = msg.cmd->ranUeNgapId;
        mgmt->amfUeNgapId = msg.cmd->amfUeNgapId;
        mgmt->address = msg.address;
        m_base->ngapTask->push(std::move(mgmt));
        return;
    }

    pauseTasks();

    uint64_t currentTime = utils::CurrentTimeMillis();
    uint64_t endTime = currentTime + PAUSE_CONFIRM_TIMEOUT;

    bool isPaused = false;
    while (currentTime < endTime)
    {
        currentTime = utils::CurrentTimeMillis();
        if (isAllPaused())
        {
            isPaused = true;
            break;
        }
        utils::Sleep(PAUSE_POLLING);
    }

    if (!isPaused)
    {
        sendError(msg.address, "gNB is unable process command due to pausing timeout");
    }
    else
    {
        handleCmdImpl(msg);
    }

    unpauseTasks();
}

void GnbCmdHandler::handleCmdImpl(NmGnbCliCommand &msg)
{
    switch (msg.cmd->present)
    {
    case app::GnbCliCommand::STATUS: {
        sendResult(msg.address, ToJson(m_base->appTask->m_statusInfo).dumpYaml());
        break;
    }
    case app::GnbCliCommand::INFO: {
        sendResult(msg.address, ToJson(*m_base->config).dumpYaml());
        break;
    }
    case app::GnbCliCommand::AMF_LIST: {
        Json json = Json::Arr({});
        for (auto &amf : m_base->ngapTask->m_amfCtx)
            json.push(Json::Obj({{"id", amf.first}}));
        sendResult(msg.address, json.dumpYaml());
        break;
    }
    case app::GnbCliCommand::AMF_INFO: {
        if (m_base->ngapTask->m_amfCtx.count(msg.cmd->amfId) == 0)
            sendError(msg.address, "AMF not found with given ID");
        else
        {
            auto amf = m_base->ngapTask->m_amfCtx[msg.cmd->amfId];
            sendResult(msg.address, ToJson(*amf).dumpYaml());
        }
        break;
    }
    case app::GnbCliCommand::UE_LIST: {
        Json json = Json::Arr({});
        for (auto &ue : m_base->ngapTask->m_ueCtx)
        {
            json.push(Json::Obj({
                {"ue-id", ue.first},
                {"ran-ngap-id", ue.second->ranUeNgapId},
                {"amf-ngap-id", ue.second->amfUeNgapId},
            }));
        }
        sendResult(msg.address, json.dumpYaml());
        break;
    }
    case app::GnbCliCommand::UE_COUNT: {
        sendResult(msg.address, std::to_string(m_base->ngapTask->m_ueCtx.size()));
        break;
    }
    case app::GnbCliCommand::UE_RELEASE_REQ: {
        if (m_base->ngapTask->m_ueCtx.count(msg.cmd->ueId) == 0)
            sendError(msg.address, "UE not found with given ID");
        else
        {
            auto ue = m_base->ngapTask->m_ueCtx[msg.cmd->ueId];
            m_base->ngapTask->sendContextRelease(ue->ctxId, NgapCause::RadioNetwork_unspecified);
            sendResult(msg.address, "Requesting UE context release");
        }
        break;
    }
    case app::GnbCliCommand::GNB_FULL_RESET:
    case app::GnbCliCommand::GNB_PARTIAL_RESET:
    case app::GnbCliCommand::GNB_RESET_STATUS:
        // Routed to the NGAP task in handleCmd() (never under the pause path); they do not reach here.
        break;
    }
}

} // namespace nr::gnb