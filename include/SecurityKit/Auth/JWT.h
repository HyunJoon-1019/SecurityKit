#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <unordered_map>
#include <chrono>

namespace SecurityKit {

enum class JWTAlgo {
    HS256,  // HMAC-SHA256 (공유 비밀키)
    HS512,  // HMAC-SHA512 (공유 비밀키)
    RS256,  // RSA-PSS-SHA256 (Sign: privKey DER / Verify: pubKey DER)
    ES256,  // ECDSA-P256-SHA256 (Sign: privKey DER / Verify: pubKey DER)
};

struct JWTClaims {
    std::unordered_map<std::string, std::string> data;
    std::chrono::system_clock::time_point        exp; // 만료 시각
    bool                                          hasExp = false;
};

class JWT {
public:
    // 서명 생성
    static SKResult Sign(JWTAlgo algo,
                         const ByteArray& secret,
                         const JWTClaims& claims,
                         std::string&     outToken);

    // 검증 및 파싱 (만료 자동 확인)
    static SKResult Verify(JWTAlgo algo,
                           const ByteArray& secret,
                           const std::string& token,
                           JWTClaims&         outClaims);
};

} // namespace SecurityKit
