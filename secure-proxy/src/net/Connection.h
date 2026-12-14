#pragma once

#include <cstdint>
#include <functional>
#include <memory>

#include "http/HttpParser.h"
#include "http/HttpResponse.h"
#include "net/Buffer.h"
#include "net/EventLoop.h"

// One client connection: non-blocking read, incremental HTTP parsing,
// response write with partial-write handling.
class Connection : public std::enable_shared_from_this<Connection> {
public:
    using Router = std::function<HttpResponse(const HttpRequest&)>;

    Connection(EventLoop& loop, int fd, Router router);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    void start();

private:
    void handleEvent(uint32_t events);
    void handleRead();
    void handleWrite();
    void processRequests();
    void close();

    EventLoop& loop_;
    int fd_;
    Router router_;
    Buffer in_;
    Buffer out_;
    HttpParser parser_;
    bool closing_ = false;
    bool closeAfterWrite_ = false;
};
