#include "net/Connection.h"

#include <sys/epoll.h>
#include <unistd.h>

#include <cerrno>

namespace {
constexpr size_t kReadChunk = 64 * 1024;
}  // namespace

Connection::Connection(EventLoop& loop, int fd, Router router)
    : loop_(loop), fd_(fd), router_(std::move(router)) {}

Connection::~Connection() {
    if (fd_ >= 0) ::close(fd_);
}

void Connection::start() {
    std::weak_ptr<Connection> weak = weak_from_this();
    loop_.addFd(
        fd_, EPOLLIN | EPOLLET,
        [weak](uint32_t events) {
            if (auto self = weak.lock()) self->handleEvent(events);
        },
        shared_from_this());
}

void Connection::handleEvent(uint32_t events) {
    if (closing_) return;
    if (events & EPOLLERR) {
        close();
        return;
    }
    if (events & (EPOLLIN | EPOLLRDHUP)) {
        handleRead();
        if (closing_) return;
    }
    if (events & EPOLLOUT) handleWrite();
}

void Connection::handleRead() {
    char buf[kReadChunk];
    while (true) {
        ssize_t n = ::read(fd_, buf, sizeof buf);
        if (n > 0) {
            in_.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) {  // peer closed
            close();
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        close();
        return;
    }
    processRequests();
}

void Connection::processRequests() {
    while (!closing_) {
        HttpRequest req;
        std::string error;
        ParseResult result = parser_.parse(in_, req, error);
        if (result == ParseResult::NeedMore) break;

        if (result == ParseResult::Error) {
            HttpResponse resp;
            resp.status = 400;
            resp.headers["Content-Type"] = "text/plain";
            resp.body = error + "\n";
            std::string payload = resp.serialize(false);
            out_.append(payload.data(), payload.size());
            closeAfterWrite_ = true;
            break;
        }

        HttpResponse resp = router_(req);
        std::string payload = resp.serialize(req.keepAlive);
        out_.append(payload.data(), payload.size());

        parser_.reset();
        if (!req.keepAlive) {
            closeAfterWrite_ = true;
            break;
        }
    }
    if (!closing_ && out_.readableBytes() > 0) handleWrite();
}

void Connection::handleWrite() {
    while (out_.readableBytes() > 0) {
        ssize_t n = ::write(fd_, out_.data(), out_.readableBytes());
        if (n > 0) {
            out_.retrieve(static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            loop_.modFd(fd_, EPOLLIN | EPOLLOUT | EPOLLET);
            return;
        }
        close();
        return;
    }
    if (closeAfterWrite_) {
        close();
        return;
    }
    loop_.modFd(fd_, EPOLLIN | EPOLLET);
}

void Connection::close() {
    if (closing_) return;
    closing_ = true;
    loop_.delFd(fd_);
    ::close(fd_);
    fd_ = -1;
}
