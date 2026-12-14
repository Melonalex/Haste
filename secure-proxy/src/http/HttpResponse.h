#pragma once

#include <string>
#include <unordered_map>

struct HttpResponse {
    int status = 200;
    std::unordered_map<std::string, std::string> headers;
    std::string body;

    std::string serialize(bool keepAlive) const;
};
