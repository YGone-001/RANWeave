#pragma once

#include <string>
#include <cstdint>

namespace sctp
{

class SctpServer
{
  private:
    int sd;

  public:
    SctpServer(const std::string &address, uint16_t port);
    ~SctpServer();

    void start();

    // TODO: Other functionalities
};

} // namespace sctp