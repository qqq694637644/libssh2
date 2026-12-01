// SPDX-License-Identifier: BSD-3-Clause
#ifndef PROXY_PROTOCOL_HPP
#define PROXY_PROTOCOL_HPP

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace proxy {

constexpr std::size_t kMaxControlLine = 512;
constexpr std::size_t kMaxQueuedBytes = 1024 * 1024;
constexpr std::size_t kIoChunk = 32768;

inline bool protocol_atom(const std::string& value)
{
    return !value.empty() && value.size() <= 64 &&
           std::all_of(value.begin(), value.end(), [](unsigned char c) {
               return std::isalnum(c) || c == '_' || c == '-';
           });
}

class LineBuffer {
public:
    bool append(const char* data, std::size_t size)
    {
        if(buffer_.size() + size > kMaxControlLine * 8) return false;
        buffer_.append(data, size);
        return true;
    }

    bool next(std::string& line)
    {
        const auto pos = buffer_.find('\n');
        if(pos == std::string::npos) return false;
        if(pos > kMaxControlLine) return false;
        line.assign(buffer_, 0, pos);
        if(!line.empty() && line.back() == '\r') line.pop_back();
        buffer_.erase(0, pos + 1);
        return true;
    }

    std::string take_remainder()
    {
        std::string out;
        out.swap(buffer_);
        return out;
    }

private:
    std::string buffer_;
};

class ByteQueue {
public:
    bool append(const char* data, std::size_t size)
    {
        if(size > kMaxQueuedBytes - bytes_) return false;
        chunks_.emplace_back(data, data + size);
        bytes_ += size;
        return true;
    }

    bool append(const std::string& value)
    {
        return append(value.data(), value.size());
    }

    bool empty() const { return bytes_ == 0; }
    std::size_t size() const { return bytes_; }

    const char* data() const
    {
        return chunks_.empty() ? nullptr : chunks_.front().data() + offset_;
    }

    std::size_t contiguous_size() const
    {
        return chunks_.empty() ? 0 : chunks_.front().size() - offset_;
    }

    void consume(std::size_t size)
    {
        while(size && !chunks_.empty()) {
            const auto available = chunks_.front().size() - offset_;
            const auto used = std::min(size, available);
            offset_ += used;
            bytes_ -= used;
            size -= used;
            if(offset_ == chunks_.front().size()) {
                chunks_.pop_front();
                offset_ = 0;
            }
        }
    }

    std::string take(std::size_t maximum)
    {
        std::string out;
        const auto wanted = std::min(maximum, bytes_);
        out.reserve(wanted);
        std::size_t remaining = wanted;
        while(remaining && !chunks_.empty()) {
            const auto available = chunks_.front().size() - offset_;
            const auto used = std::min(remaining, available);
            out.append(chunks_.front().data() + offset_, used);
            consume(used);
            remaining -= used;
        }
        return out;
    }

private:
    std::deque<std::vector<char>> chunks_;
    std::size_t offset_ = 0;
    std::size_t bytes_ = 0;
};

} // namespace proxy
#endif
