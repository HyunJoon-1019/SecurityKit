#pragma once
#include <string>
#include <cstddef>

namespace SecurityKit {

// 보안 문자열: 소멸 시 메모리를 자동으로 zero-fill
// std::string은 소멸 시 내용을 지우지 않아 heap에 평문이 남을 수 있음
class SecureString {
public:
    SecureString() = default;
    explicit SecureString(const char* str);
    explicit SecureString(const std::string& str);
    SecureString(const SecureString& other);
    SecureString(SecureString&& other) noexcept;
    ~SecureString();

    SecureString& operator=(const SecureString& other);
    SecureString& operator=(SecureString&& other) noexcept;
    SecureString& operator=(const std::string& str);
    SecureString& operator=(const char* str);

    const char* c_str()  const;
    size_t      size()   const { return size_; }
    bool        empty()  const { return size_ == 0; }

    // 일반 string으로 변환 (호출자가 메모리 책임)
    std::string ToStdString() const;

    void Clear();

private:
    char*  data_ = nullptr;
    size_t size_ = 0;
    size_t cap_  = 0;

    void Assign(const char* str, size_t len);
    void Wipe();
};

} // namespace SecurityKit
