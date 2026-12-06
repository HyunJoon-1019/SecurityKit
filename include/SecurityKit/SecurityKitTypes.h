#pragma once
#include <vector>
#include <string>
#include <cstdint>

namespace SecurityKit {

using ByteArray = std::vector<uint8_t>;

// 공통 에러 코드
enum class SKResult {
    Ok = 0,
    InvalidArgument,
    InvalidKeySize,
    InvalidIVSize,
    AuthTagMismatch,     // GCM 인증 실패 (복호화 시 데이터 변조 감지)
    BufferTooSmall,
    RandomFailure,
    CryptoError,
    IOError,
    NotSupported,
    MemoryLockFailed,
    TokenExpired,        // JWT 등 토큰 만료 (유효하나 유효기간 초과)
};

inline bool SKOk(SKResult r) { return r == SKResult::Ok; }

} // namespace SecurityKit
