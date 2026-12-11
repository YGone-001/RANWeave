#pragma once

#include <lib/udp/server.hpp>
#include <utils/nts.hpp>
#include <utils/octet_string.hpp>

namespace udp
{

struct NwUdpServerReceive : NtsMessage
{
    OctetString packet;
    InetAddress fromAddress;

    explicit NwUdpServerReceive(OctetString &&packet, const InetAddress &fromAddress)
        : NtsMessage(NtsMessageType::UDP_SERVER_RECEIVE), packet(std::move(packet)), fromAddress(fromAddress)
    {
    }
};

class UdpServerTask : public NtsTask
{
  private:
    UdpServer *server;
    NtsTask *targetTask;

  public:
    explicit UdpServerTask(NtsTask *targetTask);
    UdpServerTask(const std::string &address, uint16_t port, NtsTask *targetTask);
    ~UdpServerTask() override;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

  public:
    void send(const InetAddress &to, const OctetString &packet);
    bool trySend(const InetAddress &to, const OctetString &packet);
};

} // namespace udp
