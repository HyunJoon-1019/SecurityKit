#pragma once
#include "../SecurityKitTypes.h"

namespace SecurityKit {

// AES-256-GCM 인증 암호화 (AEAD)
// CoreKit AES256Cipher(CBC)와 달리 암호화+무결성 인증을 동시에 제공
class AEADCipher {
public:
    static constexpr size_t KeySize  = 32; // 256-bit
    static constexpr size_t IVSize   = 12; // 96-bit (GCM 권장)
    static constexpr size_t TagSize  = 16; // 128-bit 인증 태그

    // 암호화: plaintext → ciphertext + tag
    // iv는 12바이트, aad(추가 인증 데이터)는 선택적
    static SKResult Encrypt(
        const ByteArray& key,
        const ByteArray& iv,
        const ByteArray& plaintext,
        ByteArray&       ciphertext,
        ByteArray&       tag,
        const ByteArray& aad = {}
    );

    // 복호화: ciphertext + tag → plaintext
    // 태그 불일치 시 SKResult::AuthTagMismatch 반환 (데이터 변조 감지)
    static SKResult Decrypt(
        const ByteArray& key,
        const ByteArray& iv,
        const ByteArray& ciphertext,
        const ByteArray& tag,
        ByteArray&       plaintext,
        const ByteArray& aad = {}
    );

    // 편의 함수: IV 자동 생성 후 [IV(12) | ciphertext | tag(16)] 형태로 반환
    static SKResult EncryptAutoIV(
        const ByteArray& key,
        const ByteArray& plaintext,
        ByteArray&       out,
        const ByteArray& aad = {}
    );

    // EncryptAutoIV 출력을 복호화
    static SKResult DecryptAutoIV(
        const ByteArray& key,
        const ByteArray& in,
        ByteArray&       plaintext,
        const ByteArray& aad = {}
    );
};

} // namespace SecurityKit
