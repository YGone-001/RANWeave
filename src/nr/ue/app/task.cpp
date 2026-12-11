#include "task.hpp"
#include "cmd_handler.hpp"
#include <lib/nas/utils.hpp>
#include <nr/ue/nas/task.hpp>
#include <nr/ue/rls/task.hpp>
#include <platform/tun/naming.hpp>
#include <nr/ue/tun/tun.hpp>
#include <unistd.h>
#include <utils/common.hpp>
#include <utils/constants.hpp>

static constexpr const int SWITCH_OFF_TIMER_ID = 1;
static constexpr const int SWITCH_OFF_DELAY = 500;

// The namespace name for one PDU session. Each part is checked before anything is created,
// and an unsafe part is refused rather than rewritten: turning something like 'p6ns7/x' into
// 'p6ns7-x' would silently name a different namespace that may already exist and belong to
// someone else, which is exactly how a preserved laboratory namespace gets deleted.
static bool BuildNamespaceName(const nr::ue::UeConfig &config, int psi, const std::string &apn,
                               std::string &nsName, std::string &error)
{
    // The prefix is bounded by the configuration parser, and the identity is never empty: a
    // parsed SUPI is 4 to 15 digits, and the fallback node name is a literal.
    nsName = platform::tun::ComposeNamespaceName(config.nsNamePrefix.value_or(cons::TunNamePrefix),
                                               config.supi.has_value() ? config.supi->value : config.getNodeName(),
                                               apn, psi, error);
    return !nsName.empty();
}

namespace nr::ue
{

UeAppTask::UeAppTask(TaskBase *base) : m_base{base}
{
    m_logger = m_base->logBase->makeUniqueLogger(m_base->config->getLoggerPrefix() + "app");
}

void UeAppTask::onStart()
{
}

void UeAppTask::onQuit()
{
    for (auto &tunTask : m_tunTasks)
    {
        if (tunTask != nullptr)
        {
            tunTask->quit();
            delete tunTask;
            tunTask = nullptr;
        }
    }
}

void UeAppTask::onLoop()
{
    auto msg = take();
    if (!msg)
        return;

    switch (msg->msgType)
    {
    case NtsMessageType::UE_TUN_TO_APP: {
        auto &w = dynamic_cast<NmUeTunToApp &>(*msg);
        switch (w.present)
        {
        case NmUeTunToApp::DATA_PDU_DELIVERY: {
            auto m = std::make_unique<NmUeAppToNas>(NmUeAppToNas::UPLINK_DATA_DELIVERY);
            m->psi = w.psi;
            m->data = std::move(w.data);
            m_base->nasTask->push(std::move(m));
            break;
        }
        case NmUeTunToApp::TUN_ERROR: {
            m_logger->err("TUN failure [%s]", w.error.c_str());
            break;
        }
        }
        break;
    }
    case NtsMessageType::UE_NAS_TO_APP: {
        auto &w = dynamic_cast<NmUeNasToApp &>(*msg);
        switch (w.present)
        {
        case NmUeNasToApp::PERFORM_SWITCH_OFF: {
            setTimer(SWITCH_OFF_TIMER_ID, SWITCH_OFF_DELAY);
            break;
        }
        case NmUeNasToApp::DOWNLINK_DATA_DELIVERY: {
            auto *tunTask = m_tunTasks[w.psi];
            if (tunTask)
            {
                auto m = std::make_unique<NmAppToTun>(NmAppToTun::DATA_PDU_DELIVERY);
                m->psi = w.psi;
                m->data = std::move(w.data);
                tunTask->push(std::move(m));
            }
            break;
        }
        }
        break;
    }
    case NtsMessageType::UE_STATUS_UPDATE: {
        receiveStatusUpdate(dynamic_cast<NmUeStatusUpdate &>(*msg));
        break;
    }
    case NtsMessageType::UE_CLI_COMMAND: {
        auto &w = dynamic_cast<NmUeCliCommand &>(*msg);
        UeCmdHandler handler{m_base};
        handler.handleCmd(w);
        break;
    }
    case NtsMessageType::TIMER_EXPIRED: {
        auto &w = dynamic_cast<NmTimerExpired &>(*msg);
        if (w.timerId == SWITCH_OFF_TIMER_ID)
        {
            m_logger->info("UE device is switching off");
            m_base->ueController->performSwitchOff(m_base->ue);
        }
        break;
    }
    default:
        m_logger->unhandledNts(*msg);
        break;
    }
}

void UeAppTask::receiveStatusUpdate(NmUeStatusUpdate &msg)
{
    if (msg.what == NmUeStatusUpdate::SESSION_ESTABLISHMENT)
    {
        setupTunInterface(msg);
        return;
    }

    if (msg.what == NmUeStatusUpdate::SESSION_RELEASE)
    {
        if (m_tunTasks[msg.psi] != nullptr)
        {
            m_tunTasks[msg.psi]->quit();
            delete m_tunTasks[msg.psi];
            m_tunTasks[msg.psi] = nullptr;
        }

        m_logger->debug("NR UE session release applied PSI=%d", msg.psi);
        return;
    }

    if (msg.what == NmUeStatusUpdate::CM_STATE)
    {
        m_cmState = msg.cmState;
        return;
    }
}

void UeAppTask::setupTunInterface(const NmUeStatusUpdate &session)
{
    if (!utils::IsRoot())
    {
        m_logger->err("TUN interface could not be setup. Permission denied. Please run the UE with 'sudo'");
        return;
    }

    if (!session.pduAddress.has_value())
    {
        m_logger->err("Connection could not setup. PDU address is missing.");
        return;
    }

    const auto families = platform::ip::SessionFamilies(static_cast<unsigned>(session.sessionType));
    const auto &wire = session.pduAddress->pduAddressInformation;
    if (!families || session.pduAddress->sessionType != session.sessionType)
        return;
    const auto address = platform::ip::DecodeSessionAddress(*families, wire.data(), wire.length());
    if (!address)
        return;

    int psi = session.psi;
    if (psi == 0 || psi > 15)
    {
        m_logger->err("Connection could not setup. Invalid PSI.");
        return;
    }

    if (m_tunTasks[psi] != nullptr)
    {
        m_logger->err("Connection could not setup. TUN task for specified PSI is non-null.");
        return;
    }

    std::string error{}, allocatedName{};
    std::string requestedName = cons::TunNamePrefix;
    std::string requestedNetmask = cons::TunNetmask;
    std::string nsName{};
    if (m_base->config->tunName.has_value())
        requestedName = *m_base->config->tunName;
    if (m_base->config->tunNetmask.has_value())
        requestedNetmask = *m_base->config->tunNetmask;
    if (m_base->config->useNamespace)
    {
        std::string nameError;
        if (!BuildNamespaceName(*m_base->config, psi, session.apn.value_or("default"), nsName, nameError))
        {
            m_logger->err("Connection could not setup. %s.", nameError.c_str());
            return;
        }
    }

    int fd = tun::TunAllocate(requestedName.c_str(), allocatedName, nsName, m_base->config->useNamespace, error);
    if (fd < 0 || error.length() > 0)
    {
        m_logger->err("TUN allocation failure [%s]", error.c_str());
        return;
    }

    const std::string ipAddress = address->ipv4
        ? utils::OctetStringToIp(OctetString::FromOctet4(octet4{(*address->ipv4)[0], (*address->ipv4)[1],
                                                    (*address->ipv4)[2], (*address->ipv4)[3]}))
        : "IPv6 prefix pending";
    const bool namespaced = m_base->config->useNamespace;
    const bool routing = m_base->config->configureRouting;
    const bool v6Ready = !address->iid ||
        tun::TunConfigureIpv6(allocatedName, *address->iid, cons::TunMtu, nsName, namespaced, namespaced && routing, error);
    const bool v4Ready = v6Ready && (!address->ipv4 ||
        tun::TunConfigure(allocatedName, ipAddress, requestedNetmask, cons::TunMtu, nsName, namespaced, routing, error));
    if (!v4Ready)
    {
        m_logger->err("TUN configuration failure [%s]", error.c_str());
        close(fd);
        if (m_base->config->useNamespace)
        {
            std::string cleanupError{};
            tun::TunCleanup(allocatedName, nsName, m_base->config->useNamespace, cleanupError);
        }
        return;
    }

    auto *task = new TunTask(m_base, psi, fd, allocatedName, nsName, m_base->config->useNamespace);
    m_tunTasks[psi] = task;
    task->start();

    if (m_base->config->useNamespace)
        m_logger->info(
            "Connection setup for PDU session[%d] is successful, TUN interface[%s, %s] is up in namespace[%s].",
            session.psi, allocatedName.c_str(), ipAddress.c_str(), nsName.c_str());
    else
        m_logger->info("Connection setup for PDU session[%d] is successful, TUN interface[%s, %s] is up.",
                       session.psi, allocatedName.c_str(), ipAddress.c_str());
}

} // namespace nr::ue
