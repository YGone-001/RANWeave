#include "task.hpp"

#include <cstring>
#include <thread>
#include <utility>

#include <utils/common.hpp>

// #define MOCKED_PACKETS

#ifdef MOCKED_PACKETS
static std::string MOCK_LIST[] = {
    std::string(
        "201500320000040001000e05806f70656e3567732d616d663000600008000009f10702004000564001ff005000080009f10700000008"),

    std::string("0004403e000003000a000200060055000200010026002b2a7e005600020000215660aed893ca993801ad60ba50575cb020101c"
                "016820d4f980"
                "004ff8987b0bfcbbb8"),

    std::string("00044029000003000a0002000600550002000100260016157e03cbc05c7b007e005d020004f0f0f0f0e1360102"),

    std::string("000e00809e000009000a00020006005500020001006e000a0c3e800000303e800000001c00070009f107020040000000020001"
                "007700091c00"
                "0e000700038000005e002091f9908eefe559d08b9f958b4d7c1a94094918dedcf40bb57c55428a00d4dee90022400835693803"
                "56fffff00026"
                "402f2e7e02687a0bd3017e0042010177000bf209f107020040e700acbe54072009f10700000115020101210201005e0129"),

    std::string("0004403c000003000a0002000600550002000100260029287e02f41c3d78027e0054430f10004f00700065006e003500470053"
                "462147121062"
                "41547021490100"),
};
static int MOCK_INDEX = -1;
#endif

namespace nr::gnb
{

class SctpHandler : public sctp::ISctpHandler
{
  private:
    SctpTask *const sctpTask;
    int clientId;
    int generation; // immutable attempt token this transport/handler was created for (source-stamped on every event)

  public:
    SctpHandler(SctpTask *const sctpTask, int clientId, int generation)
        : sctpTask(sctpTask), clientId(clientId), generation(generation)
    {
    }

  private:
    void onAssociationSetup(int associationId, int inStreams, int outStreams) override
    {
        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SETUP);
        w->clientId = clientId;
        w->generation = generation;
        w->associationId = associationId;
        w->inStreams = inStreams;
        w->outStreams = outStreams;
        sctpTask->push(std::move(w));
    }

    void onAssociationShutdown() override
    {
        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SHUTDOWN);
        w->clientId = clientId;
        w->generation = generation;
        sctpTask->push(std::move(w));
    }

    void onMessage(const uint8_t *buffer, size_t length, uint16_t stream) override
    {
        auto *data = new uint8_t[length];
        std::memcpy(data, buffer, length);

        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::RECEIVE_MESSAGE);
        w->clientId = clientId;
        w->generation = generation;
        w->buffer = UniqueBuffer{data, length};
        w->stream = stream;
        sctpTask->push(std::move(w));
    }

    void onUnhandledNotification() override
    {
        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::UNHANDLED_NOTIFICATION);
        w->clientId = clientId;
        w->generation = generation;
        sctpTask->push(std::move(w));
    }

    void onConnectionReset() override
    {
        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::UNHANDLED_NOTIFICATION);
        w->clientId = clientId;
        w->generation = generation;
        sctpTask->push(std::move(w));
    }
};

[[noreturn]] static void ReceiverThread(std::pair<sctp::SctpClient *, sctp::ISctpHandler *> *args)
{
    sctp::SctpClient *client = args->first;
    sctp::ISctpHandler *handler = args->second;

    delete args;

    while (true)
        client->receive(handler);
}

SctpTask::SctpTask(TaskBase *base) : m_base{base}, m_clients{}
{
    m_logger = base->logBase->makeUniqueLogger("sctp");
}

void SctpTask::onStart()
{
}

void SctpTask::onLoop()
{
    auto msg = take();
    if (!msg)
        return;

    switch (msg->msgType)
    {
    case NtsMessageType::GNB_SCTP: {
        auto& w = dynamic_cast<NmGnbSctp &>(*msg);
        switch (w.present)
        {
        case NmGnbSctp::CONNECTION_REQUEST: {
            receiveSctpConnectionSetupRequest(w.clientId, w.localAddress, w.localPort, w.remoteAddress,
                                              w.remotePort, w.ppid, w.associatedTask, w.generation);
            break;
        }
        case NmGnbSctp::CONNECTION_CLOSE: {
            receiveConnectionClose(w.clientId, w.generation);
            break;
        }
        case NmGnbSctp::ASSOCIATION_SETUP: {
            receiveAssociationSetup(w.clientId, w.associationId, w.inStreams, w.outStreams, w.generation);
            break;
        }
        case NmGnbSctp::ASSOCIATION_SHUTDOWN: {
            receiveAssociationShutdown(w.clientId, w.generation);
            break;
        }
        case NmGnbSctp::RECEIVE_MESSAGE: {
            receiveClientReceive(w.clientId, w.stream, std::move(w.buffer), w.generation);
            break;
        }
        case NmGnbSctp::SEND_MESSAGE: {
            receiveSendMessage(w.clientId, w.stream, std::move(w.buffer), w.generation);
            break;
        }
        case NmGnbSctp::UNHANDLED_NOTIFICATION: {
            receiveUnhandledNotification(w.clientId);
            break;
        }
        default:
            m_logger->unhandledNts(*msg);
            break;
        }
        break;
    }
    default:
        m_logger->unhandledNts(*msg);
        break;
    }
}

void SctpTask::onQuit()
{
    for (auto &client : m_clients)
    {
        ClientEntry *entry = client.second;
        DeleteClientEntry(entry);
    }
    m_clients.clear();
}

void SctpTask::DeleteClientEntry(ClientEntry *entry)
{
    entry->associatedTask = nullptr;
    delete entry->receiverThread;
    delete entry->client;
    delete entry->handler;
    delete entry;
}

void SctpTask::receiveSctpConnectionSetupRequest(int clientId, const std::string &localAddress, uint16_t localPort,
                                                 const std::string &remoteAddress, uint16_t remotePort,
                                                 sctp::PayloadProtocolId ppid, NtsTask *associatedTask, int generation)
{
    m_logger->info("Trying to establish SCTP connection... (%s:%d)", remoteAddress.c_str(), remotePort);

    auto *client = new sctp::SctpClient(ppid, localAddress);

    try
    {
        client->bind(localAddress, localPort);
    }
    catch (const sctp::SctpError &exc)
    {
        m_logger->err("Binding to %s:%d failed. %s", localAddress.c_str(), localPort, exc.what());
        delete client;
        if (associatedTask != nullptr)
        {
            auto fail = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_FAILED);
            fail->clientId = clientId;
            fail->generation = generation;
            associatedTask->push(std::move(fail));
        }
        return;
    }

    // R04-A: bounded, cancellable connect. Drive the non-blocking connect to completion within a fixed application
    // budget on this task thread (no detached worker, no unbounded blocking). A timeout yields CONNECTION_FAILED and a
    // bounded retry via the existing NGAP path; the legacy blocking sctp::Connect is left intact for other callers.
    constexpr int64_t kConnectBudgetMs = 3000;
    bool connected = false;
    const int64_t connectDeadline = utils::CurrentTimeMillis() + kConnectBudgetMs;
    try
    {
        int startRc = client->startConnect(remoteAddress, remotePort);
        if (startRc == 1)
            connected = true;
        else if (startRc == 0)
        {
            while (utils::CurrentTimeMillis() < connectDeadline)
            {
                int st = client->pollConnect(50);
                if (st == 1)
                {
                    connected = true;
                    break;
                }
                if (st < 0)
                    break;
            }
        }
    }
    catch (const sctp::SctpError &exc)
    {
        m_logger->err("Connecting to %s:%d failed. %s", remoteAddress.c_str(), remotePort, exc.what());
    }

    if (!connected)
    {
        m_logger->err("Connecting to %s:%d failed or timed out within %lld ms budget", remoteAddress.c_str(), remotePort,
                      static_cast<long long>(kConnectBudgetMs));
        delete client;
        if (associatedTask != nullptr)
        {
            auto fail = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_FAILED);
            fail->clientId = clientId;
            fail->generation = generation;
            associatedTask->push(std::move(fail));
        }
        return;
    }

    m_logger->info("SCTP connection established (%s:%d)", remoteAddress.c_str(), remotePort);

    sctp::ISctpHandler *handler = new SctpHandler(this, clientId, generation);

    auto *entry = new ClientEntry;
    m_clients[clientId] = entry;

    entry->id = clientId;
    entry->client = client;
    entry->handler = handler;
    entry->associatedTask = associatedTask;
    entry->generation = generation;
    entry->receiverThread = new ScopedThread(
        [](void *arg) { ReceiverThread(reinterpret_cast<std::pair<sctp::SctpClient *, sctp::ISctpHandler *> *>(arg)); },
        new std::pair<sctp::SctpClient *, sctp::ISctpHandler *>(client, handler));
}

void SctpTask::receiveAssociationSetup(int clientId, int associationId, int inStreams, int outStreams, int generation)
{
    m_logger->debug("SCTP association setup ascId[%d]", associationId);

    auto it = m_clients.find(clientId);
    ClientEntry *entry = it == m_clients.end() ? nullptr : it->second;
    if (entry == nullptr)
    {
        m_logger->warn("Client entry not found for id: %d", clientId);
        return;
    }

    // Notify the relevant task
    auto msg = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SETUP);
    msg->clientId = clientId;
    msg->associationId = associationId;
    msg->inStreams = inStreams;
    msg->outStreams = outStreams;
    msg->generation = generation;
    entry->associatedTask->push(std::move(msg));
}

void SctpTask::receiveAssociationShutdown(int clientId, int generation)
{
    m_logger->debug("SCTP association shutdown (clientId: %d)", clientId);

    auto it = m_clients.find(clientId);
    ClientEntry *entry = it == m_clients.end() ? nullptr : it->second;
    if (entry == nullptr)
    {
        m_logger->warn("Client entry not found for id: %d", clientId);
        return;
    }

    // Notify the relevant task
    auto msg = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SHUTDOWN);
    msg->clientId = clientId;
    msg->generation = generation;
    entry->associatedTask->push(std::move(msg));
}

void SctpTask::receiveClientReceive(int clientId, uint16_t stream, UniqueBuffer &&buffer, int generation)
{
    auto it = m_clients.find(clientId);
    ClientEntry *entry = it == m_clients.end() ? nullptr : it->second;
    if (entry == nullptr)
    {
        m_logger->warn("Client entry not found for id: %d", clientId);
        return;
    }

    // Notify the relevant task
    auto msg = std::make_unique<NmGnbSctp>(NmGnbSctp::RECEIVE_MESSAGE);
    msg->clientId = clientId;
    msg->generation = generation;
    msg->stream = stream;
    msg->buffer = std::move(buffer);
    entry->associatedTask->push(std::move(msg));
}

void SctpTask::receiveUnhandledNotification(int clientId)
{
    // NOTE: For unhandled notifications, "clientId" may be invalid for some notifications.
    // Because some notification may be received after shutdown.

    // Print warning
    m_logger->warn("Unhandled SCTP notification received");
}

void SctpTask::receiveConnectionClose(int clientId, int generation)
{
    auto it = m_clients.find(clientId);
    ClientEntry *entry = it == m_clients.end() ? nullptr : it->second;
    if (entry == nullptr)
    {
        m_logger->warn("Client entry not found for id: %d", clientId);
        return;
    }

    if (generation != 0 && entry->generation != generation)
    {
        m_logger->warn("Ignoring CONNECTION_CLOSE for stale attempt (client %d gen %d, current %d)", clientId, generation,
                       entry->generation);
        return;
    }

    m_clients.erase(it); // drop the mapping BEFORE free so a stale/unknown lookup cannot see a freed entry
    DeleteClientEntry(entry);
}

void SctpTask::receiveSendMessage(int clientId, uint16_t stream, UniqueBuffer &&buffer, int generation)
{
    auto it = m_clients.find(clientId);
    ClientEntry *entry = it == m_clients.end() ? nullptr : it->second;
    if (entry == nullptr)
    {
        m_logger->warn("Client entry not found for id: %d", clientId);
        return;
    }

    if (generation != 0 && entry->generation != generation)
    {
        m_logger->warn("Ignoring SEND_MESSAGE for stale attempt (client %d gen %d, current %d)", clientId, generation,
                       entry->generation);
        return;
    }

#ifdef MOCKED_PACKETS
    {
        std::string ss = MOCK_LIST[++MOCK_INDEX];
        OctetString data = OctetString::FromHex(ss);
        auto *copy = new uint8_t[data.length()];
        std::memcpy(copy, data.data(), data.length());
        receiveClientReceive(clientId, 0, copy, data.length());
    }
#else
    entry->client->send(stream, buffer.data(), 0, buffer.size());
#endif
}

} // namespace nr::gnb
