#pragma once
#include "../SecurityKitTypes.h"
#include "../Memory/SecureString.h"

namespace SecurityKit {

enum class HashScheme {
    PBKDF2_SHA256,  // Phase 2 구현
    Argon2id,       // Phase 2 구현
    Bcrypt,         // Phase 2 구현
};

class PasswordHasher {
public:
    // 패스워드 해시 생성 (솔트 자동 포함)
    static SKResult Hash(HashScheme scheme,
                         const SecureString& password,
                         std::string& outHash);

    // 패스워드 검증
    static bool Verify(HashScheme scheme,
                       const SecureString& password,
                       const std::string&  hash);
};

} // namespace SecurityKit
