#pragma once

#include <cstdint>

// Owns the listening socket.
class Socket {
public:
    Socket();
    ~Socket();
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    void setNonBlocking();
    void setReuseAddr();
    void setReusePort();
    void bindAny(uint16_t port);
    void listen(int backlog = 1024);

    int fd() const { return fd_; }

private:
    int fd_ = -1;
};
