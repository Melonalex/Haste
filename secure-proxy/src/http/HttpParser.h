#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>

#include "net/Buffer.h"

struct HttpRequest {
    std::string method;
    std::string target;
    std::string version;
    std::unordered_map<std::string, std::string> headers;  // keys are lower-case
    std::string body;
    bool keepAlive = true;

    std::string header(const std::string& name) const;
};

enum class ParseResult { NeedMore, Complete, Error };

// Incremental HTTP/1.1 request parser. Only Content-Length bodies are
// supported; chunked transfer encoding is out of scope for M0.
class HttpParser {
public:
    ParseResult parse(Buffer& buf, HttpRequest& req, std::string& error);
    void reset();

private:
    size_t bodyRemaining_ = 0;
    bool headParsed_ = false;
    bool failed_ = false;
};
