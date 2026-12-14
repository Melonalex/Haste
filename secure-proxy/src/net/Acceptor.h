#pragma once

#include <cstdint>
#include <functional>

#include "http/HttpParser.h"
#include "http/HttpResponse.h"
#include "net/EventLoop.h"
#include "net/Socket.h"

// Accepts connections and hands each one to a Connection object.
class Acceptor {
public:
    using Router = std::function<HttpResponse(const HttpRequest&)>;

    Acceptor(EventLoop& loop, uint16_t port, Router router);
    ~Acceptor();
    Acceptor(const Acceptor&) = delete;
    Acceptor& operator=(const Acceptor&) = delete;

private:
    void handleAccept();

    EventLoop& loop_;
    Socket socket_;
    Router router_;
};
