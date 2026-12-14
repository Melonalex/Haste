#include "net/Buffer.h"

#include <algorithm>

void Buffer::append(const char* data, size_t len) {
    if (len == 0) return;
    // Compact once the consumed prefix dominates the buffer.
    if (readIdx_ > 4096 && readIdx_ * 2 > buf_.size()) {
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(readIdx_));
        readIdx_ = 0;
    }
    buf_.insert(buf_.end(), data, data + len);
}

void Buffer::retrieve(size_t len) {
    readIdx_ = std::min(readIdx_ + len, buf_.size());
    if (readIdx_ == buf_.size()) {
        buf_.clear();
        readIdx_ = 0;
    }
}

void Buffer::retrieveAll() {
    buf_.clear();
    readIdx_ = 0;
}
