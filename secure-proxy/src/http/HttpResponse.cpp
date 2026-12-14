#include "http/HttpResponse.h"

namespace {

const char* statusText(int status) {
    switch (status) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 413: return "Payload Too Large";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default: return "Unknown";
    }
}

}  // namespace

std::string HttpResponse::serialize(bool keepAlive) const {
    std::string out;
    out.reserve(body.size() + 256);

    out += "HTTP/1.1 " + std::to_string(status) + " " + statusText(status) + "\r\n";
    out += "Server: micro-proxy\r\n";
    out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    out += "Connection: ";
    out += keepAlive ? "keep-alive" : "close";
    out += "\r\n";
    for (const auto& [name, value] : headers) {
        out += name + ": " + value + "\r\n";
    }
    out += "\r\n";
    out += body;
    return out;
}
