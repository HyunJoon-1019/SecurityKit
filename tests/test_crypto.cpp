// 암호 기본기 검증 — SHA-2 · HMAC · AES-256-GCM · CSPRNG
//
// AEAD 경로는 한동안 조용히 깨져 있었다. 번들된 mbedTLS 헤더가 2.x
// 잔존본이어서 psa_aead_operation_t 를 104바이트로 알고 있었는데 4.1.0
// 라이브러리는 480바이트를 쓴다. 지역 변수로 잡아 넘기면 스택을
// 376바이트 넘겨 덮었다. 링크는 이름으로만 맞으므로 빌드는 성공한다.
// NIST 태그 한 줄이면 잡힌다.

#include "test_harness.hpp"
#include "vectors.hpp"

#include "SecurityKit/Crypto/AEADCipher.h"
#include "SecurityKit/Crypto/Hash.h"
#include "SecurityKit/Crypto/SecureRandom.h"

using namespace SecurityKit;
using namespace skt;

int main() {
    Section("SHA-2 — FIPS 180-4");
    CheckStr(Hash::Hex(HashAlgo::SHA256, std::string("abc")), skv::kSha256Abc,
             "SHA-256(\"abc\")");
    CheckStr(Hash::Hex(HashAlgo::SHA256, std::string("")), skv::kSha256Empty,
             "SHA-256(\"\")");
    CheckStr(Hash::Hex(HashAlgo::SHA512, std::string("abc")), skv::kSha512Abc,
             "SHA-512(\"abc\")");
    CheckTrue(Hash::OutputSize(HashAlgo::SHA256) == 32, "SHA-256 출력 32바이트");
    CheckTrue(Hash::OutputSize(HashAlgo::SHA512) == 64, "SHA-512 출력 64바이트");

    Section("HMAC-SHA256 — RFC 4231");
    {
        ByteArray out;
        CheckTrue(Hash::HMAC(HashAlgo::SHA256, FromHex(skv::kHmacSha256Case1Key),
                             std::string("Hi There"), out) == SKResult::Ok,
                  "1번 케이스 계산");
        CheckHex(out, skv::kHmacSha256Case1, "1번 케이스 값");

        out.clear();
        Hash::HMAC(HashAlgo::SHA256, Bytes("Jefe"),
                   std::string("what do ya want for nothing?"), out);
        CheckHex(out, skv::kHmacSha256Case2, "2번 케이스 값");
    }

    Section("상수 시간 비교");
    {
        const ByteArray a = FromHex("00112233"), b = FromHex("00112233"),
                        c = FromHex("00112234"), d = FromHex("001122");
        CheckTrue(Hash::ConstantTimeEqual(a, b),  "같은 값 → true");
        CheckTrue(!Hash::ConstantTimeEqual(a, c), "한 바이트 다름 → false");
        CheckTrue(!Hash::ConstantTimeEqual(a, d), "길이 다름 → false");
    }

    Section("AES-256-GCM — NIST CAVP");
    {
        const ByteArray key = FromHex(skv::kGcmKey);
        const ByteArray iv  = FromHex(skv::kGcmIV);
        ByteArray ct, tag;
        const SKResult r = AEADCipher::Encrypt(key, iv, ByteArray{}, ct, tag);
        CheckTrue(r == SKResult::Ok, "빈 평문 암호화");
        CheckTrue(ct.empty(), "  └ 암호문도 빈값");
        CheckHex(tag, skv::kGcmTag, "  └ 인증 태그가 NIST 값");
    }

    Section("AES-256-GCM — 왕복과 변조 탐지");
    {
        const ByteArray key = FromHex(skv::kGcmKey);
        const ByteArray iv  = FromHex(skv::kGcmIV);
        const ByteArray pt  = Bytes("the quick brown fox jumps over the lazy dog");
        const ByteArray aad = Bytes("header-v1");

        ByteArray ct, tag, back;
        CheckTrue(AEADCipher::Encrypt(key, iv, pt, ct, tag, aad) == SKResult::Ok,
                  "암호화");
        CheckTrue(ct.size() == pt.size(), "  └ 암호문 길이 == 평문 길이");
        CheckTrue(tag.size() == AEADCipher::TagSize, "  └ 태그 16바이트");
        CheckTrue(AEADCipher::Decrypt(key, iv, ct, tag, back, aad) == SKResult::Ok,
                  "복호화");
        CheckTrue(back == pt, "  └ 평문 복원");

        ByteArray badTag = tag; badTag[0] ^= 0xFF;
        ByteArray nope;
        CheckTrue(AEADCipher::Decrypt(key, iv, ct, badTag, nope, aad)
                      == SKResult::AuthTagMismatch,
                  "태그 변조 → AuthTagMismatch");

        ByteArray badCt = ct; badCt[0] ^= 0x01;
        nope.clear();
        CheckTrue(AEADCipher::Decrypt(key, iv, badCt, tag, nope, aad)
                      == SKResult::AuthTagMismatch,
                  "암호문 변조 → AuthTagMismatch");

        nope.clear();
        CheckTrue(AEADCipher::Decrypt(key, iv, ct, tag, nope, Bytes("header-v2"))
                      == SKResult::AuthTagMismatch,
                  "AAD 불일치 → AuthTagMismatch");
    }

    Section("AES-256-GCM — 잘못된 길이 거부");
    {
        const ByteArray key = FromHex(skv::kGcmKey);
        ByteArray ct, tag;
        CheckTrue(AEADCipher::Encrypt(FromHex("0011"), FromHex(skv::kGcmIV),
                                      ByteArray{}, ct, tag) != SKResult::Ok,
                  "짧은 키 거부");
        CheckTrue(AEADCipher::Encrypt(key, FromHex("0011"), ByteArray{}, ct, tag)
                      != SKResult::Ok,
                  "짧은 IV 거부");
    }

    Section("EncryptAutoIV 왕복");
    {
        const ByteArray key = FromHex(skv::kGcmKey);
        const ByteArray pt  = Bytes("auto iv payload");
        ByteArray blob, back;
        CheckTrue(AEADCipher::EncryptAutoIV(key, pt, blob) == SKResult::Ok,
                  "암호화");
        CheckTrue(blob.size() == AEADCipher::IVSize + pt.size() + AEADCipher::TagSize,
                  "  └ [IV|암호문|태그] 길이");
        CheckTrue(AEADCipher::DecryptAutoIV(key, blob, back) == SKResult::Ok,
                  "복호화");
        CheckTrue(back == pt, "  └ 평문 복원");

        // IV 가 매번 달라야 한다 (GCM 에서 IV 재사용은 치명적)
        ByteArray blob2;
        AEADCipher::EncryptAutoIV(key, pt, blob2);
        bool ivDiffers = false;
        for (size_t i = 0; i < AEADCipher::IVSize; ++i)
            if (blob[i] != blob2[i]) { ivDiffers = true; break; }
        CheckTrue(ivDiffers, "  └ IV 가 매번 다름");
    }

    Section("CSPRNG");
    {
        ByteArray a, b;
        CheckTrue(SecureRandom::Fill(a, 32) == SKResult::Ok, "32바이트 생성");
        CheckTrue(a.size() == 32, "  └ 요청한 길이");
        SecureRandom::Fill(b, 32);
        CheckTrue(a != b, "  └ 두 번 호출이 서로 다름");

        bool allZero = true;
        for (uint8_t c : a) if (c != 0) { allZero = false; break; }
        CheckTrue(!allZero, "  └ 전부 0 이 아님");
    }

    return Finish("Crypto");
}
