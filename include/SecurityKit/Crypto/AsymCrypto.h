#pragma once
#include "../SecurityKitTypes.h"

namespace SecurityKit {

// 비대칭 암호화 / 서명 / 키 교환
// PSA Crypto API 기반 (mbedTLS 4.x)
class AsymCrypto {
public:
    // ── RSA ──────────────────────────────────────────────────
    // RSA-2048 키쌍 생성 (privKey: PKCS8 DER, pubKey: SubjectPublicKeyInfo DER)
    static SKResult GenerateRSAKeyPair(ByteArray& outPrivKey, ByteArray& outPubKey,
                                        size_t bits = 2048);

    // RSA-OAEP-SHA256 암호화/복호화
    static SKResult RSAEncrypt(const ByteArray& pubKey,
                                const ByteArray& plaintext,
                                ByteArray&       out);
    static SKResult RSADecrypt(const ByteArray& privKey,
                                const ByteArray& ciphertext,
                                ByteArray&       out);

    // RSA-PSS-SHA256 서명/검증
    static SKResult RSASign  (const ByteArray& privKey,
                               const ByteArray& message,
                               ByteArray&       outSig);
    static SKResult RSAVerify(const ByteArray& pubKey,
                               const ByteArray& message,
                               const ByteArray& sig);

    // ── ECDSA (P-256) ─────────────────────────────────────────
    static SKResult GenerateECDSAKeyPair(ByteArray& outPrivKey, ByteArray& outPubKey);

    // ECDSA-SHA256 서명/검증
    static SKResult ECDSASign  (const ByteArray& privKey,
                                 const ByteArray& message,
                                 ByteArray&       outSig);
    static SKResult ECDSAVerify(const ByteArray& pubKey,
                                 const ByteArray& message,
                                 const ByteArray& sig);

    // ── X25519 ECDH ───────────────────────────────────────────
    static SKResult GenerateX25519KeyPair(ByteArray& outPrivKey, ByteArray& outPubKey);

    // 공유 비밀 계산 (32바이트)
    static SKResult X25519Agree(const ByteArray& privKey,
                                 const ByteArray& peerPubKey,
                                 ByteArray&       outShared);
};

} // namespace SecurityKit
