#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <cstdint>

namespace SecurityKit {

// RFC 6238 Time-based One-Time Password
class TOTP {
public:
    static constexpr int DefaultDigits   = 6;
    static constexpr int DefaultInterval = 30; // seconds

    // 현재 시각 기준 OTP 생성
    static std::string Generate(const ByteArray& secret,
                                int digits   = DefaultDigits,
                                int interval = DefaultInterval);

    // OTP 검증 (window: 앞뒤 허용 스텝 수)
    static bool Verify(const ByteArray& secret,
                       const std::string& otp,
                       int window   = 1,
                       int digits   = DefaultDigits,
                       int interval = DefaultInterval);

    // Base32 시크릿을 ByteArray로 디코딩
    static SKResult DecodeBase32(const std::string& base32, ByteArray& out);
};

} // namespace SecurityKit
