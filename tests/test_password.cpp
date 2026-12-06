// 패스워드 해시 검증 — Argon2id · bcrypt · PBKDF2
//
// 핵심은 "외부에서 온 해시를 검증할 수 있는가" 다. 자기 출력을 자기가
// 다시 읽는 왕복만 보면, 구현이 표준과 달라도 전부 통과한다. 실제로
// 이 라이브러리의 Argon2id 와 bcrypt 는 왕복을 통과하면서 표준과
// 다른 값을 내고 있었다.

#include "test_harness.hpp"
#include "vectors.hpp"

#include "SecurityKit/Auth/PasswordHasher.h"
#include "SecurityKit/Memory/SecureString.h"

using namespace SecurityKit;
using namespace skt;

namespace {

void VerifyExternal(HashScheme scheme, const char* pw, const char* hash,
                    const char* label) {
    const bool ok = PasswordHasher::Verify(scheme, SecureString(pw), hash);
    CheckTrue(ok, label);

    // 틀린 암호는 거부해야 한다. 그냥 true 를 돌려주는 구현을 걸러낸다.
    const bool bad = PasswordHasher::Verify(scheme,
                                            SecureString("\x01 wrong \x02"), hash);
    CheckTrue(!bad, "  └ 틀린 암호 거부");
}

void RoundTrip(HashScheme scheme, const char* pw, size_t expectLen,
               const char* label) {
    std::string h;
    const SKResult r = PasswordHasher::Hash(scheme, SecureString(pw), h);
    CheckTrue(r == SKResult::Ok, label);
    if (r != SKResult::Ok) return;

    if (expectLen != 0)
        CheckTrue(h.size() == expectLen, "  └ 문자열 길이가 정경값");

    CheckTrue(PasswordHasher::Verify(scheme, SecureString(pw), h),
              "  └ 만든 해시를 자기가 검증");
    CheckTrue(!PasswordHasher::Verify(scheme, SecureString("other"), h),
              "  └ 다른 암호 거부");

    // 같은 암호를 두 번 해시하면 솔트가 달라 결과가 달라야 한다
    std::string h2;
    PasswordHasher::Hash(scheme, SecureString(pw), h2);
    CheckTrue(h != h2, "  └ 솔트가 매번 다름");
}

} // namespace

int main() {
    Section("Argon2id — RFC 9106 검증 레퍼런스 벡터");
    for (const auto& c : skv::kArgon2id)
        VerifyExternal(HashScheme::Argon2id, c.password, c.phc,
                       "레퍼런스 PHC 문자열 검증");

    Section("Argon2id — 패딩 붙은 예전 형태 호환");
    CheckTrue(PasswordHasher::Verify(HashScheme::Argon2id,
                                     SecureString("password"), skv::kArgon2idPadded),
              "base64 패딩이 있어도 읽힘");

    Section("Argon2id — 새로 만드는 해시");
    RoundTrip(HashScheme::Argon2id, "correct horse battery staple", 0,
              "Hash 성공");
    {
        std::string h;
        PasswordHasher::Hash(HashScheme::Argon2id, SecureString("x"), h);
        // PHC 정경: base64 필드에 '=' 패딩이 없어야 다른 구현이 읽는다.
        const size_t lastDollar = h.rfind('$');
        const bool   unpadded   = lastDollar != std::string::npos &&
                                  h.find('=', lastDollar) == std::string::npos;
        CheckTrue(unpadded, "태그 필드에 base64 패딩이 없음");
        CheckTrue(h.compare(0, 23, "$argon2id$v=19$m=65536,") == 0,
                  "PHC 접두가 정경 형태");
    }

    Section("bcrypt — jBCrypt/OpenBSD 공표 벡터");
    for (const auto& c : skv::kBcrypt)
        VerifyExternal(HashScheme::Bcrypt, c.password, c.hash,
                       "$2a$ 공표 해시 검증");

    Section("bcrypt — 새로 만드는 해시");
    RoundTrip(HashScheme::Bcrypt, "hunter2", 60, "Hash 성공");
    {
        std::string h;
        PasswordHasher::Hash(HashScheme::Bcrypt, SecureString(""), h);
        CheckTrue(h.size() == 60, "빈 암호도 정상 처리 (0 나누기 없음)");
        CheckTrue(PasswordHasher::Verify(HashScheme::Bcrypt, SecureString(""), h),
                  "  └ 빈 암호 검증");
    }
    {
        // 72바이트를 넘는 암호는 잘린다. 같은 72바이트 접두를 가지면
        // 같은 해시가 되는 것이 bcrypt 의 알려진 성질이다.
        const std::string a(72, 'a');
        std::string h;
        PasswordHasher::Hash(HashScheme::Bcrypt, SecureString(a), h);
        CheckTrue(PasswordHasher::Verify(HashScheme::Bcrypt,
                                         SecureString(a + "extra"), h),
                  "72바이트 초과분은 무시됨 (bcrypt 성질)");
    }

    Section("PBKDF2-HMAC-SHA256 — RFC 7914 11절 벡터");
    VerifyExternal(HashScheme::PBKDF2_SHA256, "passwd",
                   "$pbkdf2-sha256$1$c2FsdA$VawEblbjCJ/sFpHCJUS2BflBhSFt3gRl5oudV8INrLw",
                   "passwd / salt / c=1");
    VerifyExternal(HashScheme::PBKDF2_SHA256, "Password",
                   "$pbkdf2-sha256$80000$TmFDbA$TdzY9guYviGDDO5e8icB+WQaRBjQTAQUrv8Ih2s0q1Y",
                   "Password / NaCl / c=80000");

    Section("PBKDF2 — 새로 만드는 해시");
    RoundTrip(HashScheme::PBKDF2_SHA256, "correct horse battery staple", 0,
              "Hash 성공");

    Section("스킴을 섞으면 거부되어야 한다");
    CheckTrue(!PasswordHasher::Verify(HashScheme::Bcrypt, SecureString("password"),
                                      skv::kArgon2id[0].phc),
              "Argon2 해시를 bcrypt 로 검증하면 false");
    CheckTrue(!PasswordHasher::Verify(HashScheme::Argon2id, SecureString("abc"),
                                      skv::kBcrypt[2].hash),
              "bcrypt 해시를 Argon2 로 검증하면 false");
    CheckTrue(!PasswordHasher::Verify(HashScheme::Argon2id, SecureString("x"), ""),
              "빈 문자열 거부");
    CheckTrue(!PasswordHasher::Verify(HashScheme::Argon2id, SecureString("x"),
                                      "$argon2id$v=19$garbage"),
              "망가진 PHC 거부");

    return Finish("PasswordHasher");
}
