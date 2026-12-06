#pragma once

// 외부에서 공표된 검증 벡터.
//
// 전부 이 라이브러리 밖에서 온 값이다. 자기 출력을 자기가 다시 읽는
// 왕복 테스트는 구현이 표준과 달라도 통과하므로, 표준 쪽 값을 직접
// 박아 둔다. Argon2id 와 bcrypt 의 경우 실제로 이 벡터들만이 버그를
// 잡아냈다 — 왕복은 통과하고 있었다.

namespace skv {

// ── SHA-2 (FIPS 180-4 부록) ───────────────────────────────────────────
constexpr const char* kSha256Abc =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
constexpr const char* kSha256Empty =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
constexpr const char* kSha512Abc =
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

// ── HMAC-SHA256 (RFC 4231) ────────────────────────────────────────────
// 2번 케이스: key "Jefe", data "what do ya want for nothing?"
constexpr const char* kHmacSha256Case2 =
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
// 1번 케이스: key 0x0b×20, data "Hi There"
constexpr const char* kHmacSha256Case1Key  = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
constexpr const char* kHmacSha256Case1 =
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

// ── AES-256-GCM (NIST CAVP, gcmEncryptExtIV256) ───────────────────────
// 빈 평문·빈 AAD. 태그만 나온다.
constexpr const char* kGcmKey   = "b52c505a37d78eda5dd34f20c22540ea"
                                  "1b58963cf8e5bf8ffa85f9f2492505b4";
constexpr const char* kGcmIV    = "516c33929df5a3284ff463d7";
constexpr const char* kGcmTag   = "bdc1ac884d332457a1d2664f168c76f0";

// ── PBKDF2-HMAC-SHA256 (RFC 7914 11절) ────────────────────────────────
// password "passwd", salt "salt", c=1, dkLen=64
constexpr const char* kPbkdf2Passwd1 =
    "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
    "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";

// ── Argon2id (RFC 9106 공표 벡터로 검증한 독립 구현 산출) ─────────────
//
// RFC 9106 5.3 의 공표 벡터 자체는 secret 과 associated data 를 받는데
// PasswordHasher 의 공개 API 로는 그 둘을 넘길 수 없다. 그래서 먼저
// 독립 구현이 그 공표 벡터를 바이트 단위로 재현하는지 확인하고, 그
// 구현으로 secret·ad 없는 아래 값들을 만들었다.
//
// PHC 문자열은 정경대로 base64 패딩이 없다.
struct Argon2Case { const char* password; const char* phc; };

constexpr Argon2Case kArgon2id[] = {
    { "password",
      "$argon2id$v=19$m=32,t=3,p=4$c29tZXNhbHQ"
      "$uwzICj5nEUlSaRVBjG7v52G7GdXS1WegF3A+DOpqsFw" },
    { "password",
      "$argon2id$v=19$m=64,t=2,p=1$c29tZXNhbHQ"
      "$FqGkmHNGCd0BRW2kBt6fPZ2pPmyGwwChL8FGUhTOSSI" },
    { "",
      "$argon2id$v=19$m=16,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg"
      "$Vx24VVuA5LItRtHmIeBXbKvdr0EZ1alKl5ReXcJCCXA" },
    { "\xed\x95\x9c\xea\xb8\x80",   // "한글" (UTF-8)
      "$argon2id$v=19$m=32,t=2,p=2$c2FsdHNhbHRzYWx0c2FsdA"
      "$eD3oTLWkLo62Oj4sM2lNjH2FeZJT0G6Y3QEmawAZC8M" },
};

// 예전에 이 라이브러리가 패딩을 붙여 만든 형태. 계속 읽을 수 있어야 한다.
constexpr const char* kArgon2idPadded =
    "$argon2id$v=19$m=32,t=3,p=4$c29tZXNhbHQ="
    "$uwzICj5nEUlSaRVBjG7v52G7GdXS1WegF3A+DOpqsFw=";

// ── bcrypt (jBCrypt / OpenBSD 공표 벡터) ──────────────────────────────
struct BcryptCase { const char* password; const char* hash; };

constexpr BcryptCase kBcrypt[] = {
    { "",    "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s." },
    { "a",   "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe" },
    { "abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i" },
    { "abcdefghijklmnopqrstuvwxyz",
             "$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC" },
};

// ── Base32 (RFC 4648 알파벳) ──────────────────────────────────────────
// "Hello!" + 0xdeadbeef
constexpr const char* kBase32In  = "JBSWY3DPEHPK3PXP";
constexpr const char* kBase32Out = "48656c6c6f21deadbeef";

} // namespace skv
