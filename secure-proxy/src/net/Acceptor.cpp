#include "net/Acceptor.h"

#include <sys/epoll.h>
#include <sys/socket.h>

#include <cerrno>
#include <memory>

#include "net/Connection.h"

Acceptor::Acceptor(EventLoop& loop, uint16_t port, Router router)
    : loop_(loop), socket_(), router_(std::move(router)) {
    socket_.setReuseAddr();
    socket_.setReusePort();
    socket_.setNonBlocking();
    socket_.bindAny(port);
    socket_.listen();
    loop_.addFd(socket_.fd(), EPOLLIN, [this](uint32_t) { handleAccept(); });
}

Acceptor::~Acceptor() {
    loop_.delFd(socket_.fd());
}

void Acceptor::handleAccept() {
    while (true) {
        int fd = ::accept4(socket_.fd(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;  // EAGAIN means drained, other errors are treated the same
        }
        auto conn = std::make_shared<Connection>(loop_, fd, router_);
        conn->start();
    }
}
