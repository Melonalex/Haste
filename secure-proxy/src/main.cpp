#include <cstdint>
#include <exception>
#include <iostream>
#include <string>

#include "http/HttpParser.h"
#include "http/HttpResponse.h"
#include "net/Acceptor.h"
#include "net/EventLoop.h"

namespace {

// M0 placeholder router: proves the loop, parser and response path work.
HttpResponse route(const HttpRequest& req) {
    HttpResponse resp;
    if (req.target == "/__health") {
        resp.headers["Content-Type"] = "application/json";
        resp.body = "{\"status\":\"ok\"}\n";
        return resp;
    }
    resp.headers["Content-Type"] = "text/plain; charset=utf-8";
    resp.body = "micro-proxy M0\nmethod: " + req.method + "\npath: " + req.target + "\n";
    return resp;
}

}  // namespace

int main(int argc, char** argv) {
    uint16_t port = 8080;
    if (argc > 1) {
        port = static_cast<uint16_t>(std::stoi(argv[1]));
    }

    try {
        EventLoop loop;
        Acceptor acceptor(loop, port, route);
        std::cout << "micro-proxy listening on 0.0.0.0:" << port << std::endl;
        std::cout.flush();
        loop.run();
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
