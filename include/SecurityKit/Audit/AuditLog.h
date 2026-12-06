#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <functional>
#include <mutex>

namespace SecurityKit {

enum class AuditLevel { Info, Warning, Critical };

struct AuditEvent {
    std::string  timestamp;
    AuditLevel   level;
    std::string  category;
    std::string  message;
    std::string  hmac; // HMAC-SHA256 서명 (위변조 탐지)
};

// HMAC-SHA256 서명 append-only 보안 로그
// 각 항목은 서명되어 있으며, 검증 시 체인 무결성 확인
class AuditLog {
public:
    explicit AuditLog(const std::string& filePath, const ByteArray& hmacKey);

    SKResult Write(AuditLevel level,
                   const std::string& category,
                   const std::string& message);

    // 전체 로그 읽기 + HMAC 검증
    // onEvent: 각 항목 콜백, isValid: 서명 유효 여부
    SKResult Read(std::function<void(const AuditEvent&, bool isValid)> onEvent) const;

    // 위변조 여부 전체 검사
    SKResult Verify(bool& outAllValid) const;

private:
    std::string filePath_;
    ByteArray   hmacKey_;
    mutable std::mutex mutex_; // Write/Read 동시 접근 방지
};

} // namespace SecurityKit
