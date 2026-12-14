#include "net/Epoll.h"

#include <unistd.h>

#include <cerrno>

Epoll::Epoll() : epfd_(::epoll_create1(EPOLL_CLOEXEC)) {}

Epoll::~Epoll() {
    if (epfd_ >= 0) ::close(epfd_);
}

bool Epoll::add(int fd, uint32_t events) {
    struct epoll_event ev {};
    ev.events = events;
    ev.data.fd = fd;
    return ::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev) == 0;
}

bool Epoll::mod(int fd, uint32_t events) {
    struct epoll_event ev {};
    ev.events = events;
    ev.data.fd = fd;
    return ::epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev) == 0;
}

bool Epoll::del(int fd) {
    return ::epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr) == 0 || errno == ENOENT;
}

int Epoll::wait(struct epoll_event* events, int maxEvents, int timeoutMs) {
    int n = 0;
    do {
        n = ::epoll_wait(epfd_, events, maxEvents, timeoutMs);
    } while (n < 0 && errno == EINTR);
    return n;
}
