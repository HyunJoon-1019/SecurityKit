#pragma once
#include "../SecurityKitTypes.h"

namespace SecurityKit {

// 암호학적으로 안전한 난수 생성기
// Windows: BCryptGenRandom, macOS: SecRandomCopyBytes
class SecureRandom {
public:
    // [count]바이트 난수를 out에 채움
    static SKResult Fill(void* out, size_t count);

    // ByteArray 반환 버전
    static SKResult Fill(ByteArray& out, size_t count);

    // 편의 함수: count 바이트짜리 ByteArray 반환 (실패 시 빈 배열)
    static ByteArray Generate(size_t count);

    // [min, max] 범위의 uint64_t 난수
    static uint64_t Uint64(uint64_t min = 0, uint64_t max = UINT64_MAX);
};

} // namespace SecurityKit
