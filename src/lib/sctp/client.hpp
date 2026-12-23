#pragma once

#include "types.hpp"

#include <string>
#include <vector>

namespace sctp
{

class SctpClient
{
  private:
    int sd;
    const PayloadProtocolId ppid;

  public:
    explicit SctpClient(PayloadProtocolId ppid, const std::string &address);
    SctpClient(PayloadProtocolId ppid, const std::string &address, int maxAttempts, int initTimeoutMs);
    ~SctpClient();

    void bind(const std::string &address, uint16_t port);
    void connect(const std::string &address, uint16_t port) const;
    int startConnect(const std::string &address, uint16_t port);
    int pollConnect(int timeoutMs);

    void send(uint16_t stream, const uint8_t *buffer, size_t offset, size_t length);
    void send(uint16_t stream, const uint8_t *buffer, size_t length);
    void send(uint16_t stream, const std::vector<uint8_t> &data);

    void receive(ISctpHandler *handler);
    bool receiveFor(ISctpHandler *handler, int timeoutMs);
};

} // namespace sctp
