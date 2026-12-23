#pragma once

#include "types.hpp"

#include <string>

namespace sctp
{

int CreateSocket(const std::string &address);
void BindSocket(int sd, const std::string &address, uint16_t port);
void SetInitOptions(int sd, int maxRxStreams, int maxTxStreams, int maxAttempts, int initTimeoutMs);
void SetEventOptions(int sd);
void StartListening(int sd);
void CloseSocket(int sd);
void Accept(int sd);
void Connect(int sd, const std::string &address, uint16_t port);
// Non-blocking connect: returns 1 if connected immediately, 0 if in progress, negative on error/would-fail.
int StartConnect(int sd, const std::string &address, uint16_t port);
// Poll a non-blocking connect: returns 1 connected, 0 still pending, negative failed. Bounded by timeoutMs.
int PollConnect(int sd, int timeoutMs);
void SendMessage(int sd, const uint8_t *buffer, size_t length, int ppid, uint16_t stream);
void ReceiveMessage(int sd, uint32_t ppid, ISctpHandler *handler);

} // namespace sctp