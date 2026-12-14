#pragma once

#include <cstddef>
#include <vector>

// Byte buffer with a read cursor. Consumed prefix is reclaimed lazily.
class Buffer {
public:
    void append(const char* data, size_t len);

    const char* data() const { return buf_.data() + readIdx_; }
    size_t readableBytes() const { return buf_.size() - readIdx_; }

    void retrieve(size_t len);
    void retrieveAll();

private:
    std::vector<char> buf_;
    size_t readIdx_ = 0;
};
