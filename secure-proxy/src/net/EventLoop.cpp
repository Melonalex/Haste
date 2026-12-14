#include "net/EventLoop.h"

#include <sys/epoll.h>

#include <vector>

EventLoop::EventLoop() = default;
EventLoop::~EventLoop() = default;

void EventLoop::addFd(int fd, uint32_t events, Handler handler, std::shared_ptr<void> owner) {
    epoll_.add(fd, events);
    channels_[fd] = Channel{std::move(handler), std::move(owner)};
}

void EventLoop::modFd(int fd, uint32_t events) {
    epoll_.mod(fd, events);
}

void EventLoop::delFd(int fd) {
    epoll_.del(fd);
    channels_.erase(fd);
}

void EventLoop::run() {
    running_ = true;
    constexpr int kMaxEvents = 1024;
    std::vector<struct epoll_event> events(kMaxEvents);

    while (running_) {
        int n = epoll_.wait(events.data(), kMaxEvents, 1000);
        for (int i = 0; i < n; ++i) {
            auto it = channels_.find(events[i].data.fd);
            if (it == channels_.end()) continue;

            // Copy keeps the handler and its owner alive during the callback.
            Channel channel = it->second;
            uint32_t ev = events[i].events;
            if (ev & (EPOLLERR | EPOLLHUP)) {
                channel.handler(EPOLLERR);
            } else {
                channel.handler(ev);
            }
        }
    }
}

void EventLoop::stop() {
    running_ = false;
}
