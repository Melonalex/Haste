#include "http/HttpParser.h"

#include <algorithm>
#include <cctype>
#include <string_view>

namespace {

constexpr size_t kMaxHeaderBytes = 16 * 1024;
constexpr size_t kMaxBodyBytes = 8 * 1024 * 1024;

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string_view trim(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
    return v;
}

}  // namespace

std::string HttpRequest::header(const std::string& name) const {
    auto it = headers.find(toLower(name));
    return it == headers.end() ? std::string() : it->second;
}

void HttpParser::reset() {
    bodyRemaining_ = 0;
    headParsed_ = false;
    failed_ = false;
}

ParseResult HttpParser::parse(Buffer& buf, HttpRequest& req, std::string& error) {
    if (failed_) return ParseResult::Error;

    if (!headParsed_) {
        if (buf.readableBytes() == 0) return ParseResult::NeedMore;

        std::string_view raw(buf.data(), buf.readableBytes());
        size_t headEnd = raw.find("\r\n\r\n");
        if (headEnd == std::string_view::npos) {
            if (buf.readableBytes() > kMaxHeaderBytes) {
                failed_ = true;
                error = "request header too large";
                return ParseResult::Error;
            }
            return ParseResult::NeedMore;
        }

        std::string_view head = raw.substr(0, headEnd);
        size_t lineEnd = head.find("\r\n");
        std::string_view requestLine =
            lineEnd == std::string_view::npos ? head : head.substr(0, lineEnd);

        size_t sp1 = requestLine.find(' ');
        size_t sp2 = (sp1 == std::string_view::npos) ? std::string_view::npos
                                                     : requestLine.find(' ', sp1 + 1);
        if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
            failed_ = true;
            error = "malformed request line";
            return ParseResult::Error;
        }

        req.method = std::string(requestLine.substr(0, sp1));
        req.target = std::string(requestLine.substr(sp1 + 1, sp2 - sp1 - 1));
        req.version = std::string(requestLine.substr(sp2 + 1));
        if (req.method.empty() || req.target.empty() || req.version.rfind("HTTP/", 0) != 0) {
            failed_ = true;
            error = "malformed request line";
            return ParseResult::Error;
        }

        size_t pos = lineEnd == std::string_view::npos ? head.size() : lineEnd + 2;
        while (pos < head.size()) {
            size_t eol = head.find("\r\n", pos);
            std::string_view line =
                eol == std::string_view::npos ? head.substr(pos) : head.substr(pos, eol - pos);
            pos = eol == std::string_view::npos ? head.size() : eol + 2;
            if (line.empty()) break;

            size_t colon = line.find(':');
            if (colon == std::string_view::npos) {
                failed_ = true;
                error = "malformed header line";
                return ParseResult::Error;
            }
            std::string name = toLower(std::string(trim(line.substr(0, colon))));
            std::string value(trim(line.substr(colon + 1)));
            if (name.empty()) {
                failed_ = true;
                error = "empty header name";
                return ParseResult::Error;
            }
            req.headers[name] = value;
        }

        std::string connection = toLower(req.header("connection"));
        if (req.version == "HTTP/1.1") {
            req.keepAlive = connection.find("close") == std::string::npos;
        } else {
            req.keepAlive = connection.find("keep-alive") != std::string::npos;
        }

        std::string contentLength = req.header("content-length");
        if (!contentLength.empty()) {
            try {
                unsigned long long len = std::stoull(contentLength);
                if (len > kMaxBodyBytes) {
                    failed_ = true;
                    error = "request body too large";
                    return ParseResult::Error;
                }
                bodyRemaining_ = static_cast<size_t>(len);
            } catch (const std::exception&) {
                failed_ = true;
                error = "invalid content-length";
                return ParseResult::Error;
            }
        }

        buf.retrieve(headEnd + 4);
        headParsed_ = true;
    }

    if (bodyRemaining_ > 0) {
        if (buf.readableBytes() < bodyRemaining_) return ParseResult::NeedMore;
        req.body.assign(buf.data(), bodyRemaining_);
        buf.retrieve(bodyRemaining_);
        bodyRemaining_ = 0;
    }

    return ParseResult::Complete;
}
