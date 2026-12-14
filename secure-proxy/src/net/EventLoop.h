#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <unordered_map>

#include "net/Epoll.h"

// Single-threaded readiness loop. Handlers are copied before dispatch, so a
// handler may remove itself and release its owner safely while running.
class EventLoop {
public:
    using Handler = std::function<void(uint32_t)>;

    EventLoop();
    ~EventLoop();

    void addFd(int fd, uint32_t events, Handler handler, std::shared_ptr<void> owner = nullptr);
    void modFd(int fd, uint32_t events);
    void delFd(int fd);

    void run();
    void stop();

private:
    struct Channel {
        Handler handler;
        std::shared_ptr<void> owner;
    };

    Epoll epoll_;
    std::unordered_map<int, Channel> channels_;
    bool running_ = false;
};
