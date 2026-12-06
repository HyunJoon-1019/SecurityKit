#pragma once
#include "../SecurityKitTypes.h"
#include <string>

namespace SecurityKit {

enum class HashAlgo {
    SHA256,
    SHA512,
};

class Hash {
public:
    // 단일 호출 해시
    static SKResult Compute(HashAlgo algo, const ByteArray& data, ByteArray& out);
    static SKResult Compute(HashAlgo algo, const std::string& data, ByteArray& out);

    // hex 문자열로 반환하는 편의 함수
    static std::string Hex(HashAlgo algo, const ByteArray& data);
    static std::string Hex(HashAlgo algo, const std::string& data);

    // HMAC
    static SKResult HMAC(HashAlgo algo,
                         const ByteArray& key,
                         const ByteArray& data,
                         ByteArray&       out);
    static SKResult HMAC(HashAlgo algo,
                         const ByteArray& key,
                         const std::string& data,
                         ByteArray&         out);

    // 상수 시간 비교 (타이밍 공격 방지)
    static bool ConstantTimeEqual(const ByteArray& a, const ByteArray& b);

    // 출력 크기 반환
    static size_t OutputSize(HashAlgo algo);
};

} // namespace SecurityKit
