#pragma once

#include <sys/epoll.h>

#include <cstdint>

// Thin RAII wrapper around epoll.
class Epoll {
public:
    Epoll();
    ~Epoll();
    Epoll(const Epoll&) = delete;
    Epoll& operator=(const Epoll&) = delete;

    bool add(int fd, uint32_t events);
    bool mod(int fd, uint32_t events);
    bool del(int fd);

    int wait(struct epoll_event* events, int maxEvents, int timeoutMs);

private:
    int epfd_ = -1;
};
