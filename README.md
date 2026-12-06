# SecurityKit

[![Headers](https://github.com/HyunJoon-1019/SecurityKit/actions/workflows/headers.yml/badge.svg)](https://github.com/HyunJoon-1019/SecurityKit/actions/workflows/headers.yml)
[![Docs](https://github.com/HyunJoon-1019/SecurityKit/actions/workflows/docs.yml/badge.svg)](https://github.com/HyunJoon-1019/SecurityKit/actions/workflows/docs.yml)

> **포트폴리오 공개 저장소** — 공개 API 헤더, 문서, 검증 스위트만 포함합니다.
> 구현부(`src/`)는 공개하지 않으므로 이 저장소만으로는 빌드되지 않습니다.
> 코드 리뷰나 상세 내용이 필요하시면 연락 주세요.

**C++17 크로스플랫폼 보안 유틸리티 라이브러리**

패스워드 저장, 파일 암호화, 토큰 발급, 감사 로그처럼 애플리케이션이 직접 다뤄야 하는 보안 기능을 20개 모듈로 묶었습니다. 암호 primitive 는 Mbed TLS 4.1.0 의 PSA Crypto API 를 쓰고, PSA 에 없는 Argon2 와 bcrypt 는 직접 구현했습니다.

```
공개 헤더   20개    716줄
구현부      20개  4,115줄      ← 비공개
검증 스위트  5개    675줄      ← 검사 119건, 전부 통과
```

---

## 모듈

| 분류 | 모듈 | 내용 |
|---|---|---|
| **Crypto** | `AEADCipher` | AES-256-GCM 인증 암호화, IV 자동 생성 모드 |
| | `Hash` | SHA-256/512 · HMAC · 상수 시간 비교 |
| | `AsymCrypto` | X25519 키 교환 · 서명 |
| | `SecureRandom` | OS CSPRNG |
| **Auth** | `PasswordHasher` | Argon2id · bcrypt · PBKDF2-SHA256 |
| | `TOTP` | RFC 6238 · Base32 시크릿 |
| | `JWT` | HS256 · HS512 · RS256 · ES256 |
| **Memory** | `SecureString` | 소멸 시 자동 zero-fill |
| | `LockedBuffer` | 페이지 잠금(`VirtualLock`/`mlock`) — 스왑 금지 |
| **Storage** | `FileVault` | 파일 단위 암호화, 암호 기반 키 파생 |
| | `PasswordVault` | 암호 저장소 |
| | `SecureDelete` | DoD 5220.22-M 다중 패스 덮어쓰기 |
| **Audit** | `AuditLog` | 변조 감지용 체인 로그 |
| | `CodeIntegrity` | 실행 파일 해시 검증 |
| **Defense** | `AntiDebug` | 디버거 부착 감지 |
| | `Sandbox` | 샌드박스/가상화 환경 감지 |
| **Network** | `CertValidator` | X.509 체인 검증 · 핀닝 |
| | `NetworkGuard` | 연결 정책 |

---

## 설계

**`SKResult` 기반 오류 처리** — 예외를 던지지 않고 성공/실패를 값으로 돌려줍니다. 암호 함수의 실패는 정상적인 제어 흐름이고, 특히 `AuthTagMismatch`(복호화 시 변조 감지)는 호출부가 반드시 구분해서 다뤄야 하는 결과입니다.

**패스워드는 `SecureString` 으로만 받습니다** — `std::string` 은 소멸할 때 내용을 지우지 않아서 해제된 힙에 평문이 남습니다. 패스워드를 받는 모든 API 가 `SecureString` 을 요구하고, 이 타입은 소멸 시 메모리를 0 으로 덮습니다.

**Mbed TLS 를 라이브러리에 병합합니다** — 빌드 결과 `SecurityKit.lib` 하나에 Mbed TLS 3종이 들어갑니다(fat lib). 소비자가 Mbed TLS 를 따로 챙길 필요가 없고, 버전이 섞일 여지도 없습니다.

**헤더와 라이브러리를 한 빌드 산출물로 고정합니다** — 비공개 저장소는 `ThirdParty/` 전체를 `.gitignore` 하면서 Mbed TLS 4.1.0 스냅샷만 예외로 포함합니다. 이유는 [검증 문서](docs/Verification.md#헤더와-라이브러리가-어긋나면)에 적었습니다. 실제로 이 저장소를 정리하면서 발견한 가장 심각한 결함이 그것이었습니다.

```cpp
#include <SecurityKit/SecurityKit.h>

using namespace SecurityKit;

// 패스워드 저장 — Argon2id, 솔트는 자동 생성되어 결과 문자열에 포함됩니다
std::string stored;
PasswordHasher::Hash(HashScheme::Argon2id, SecureString(input), stored);
// → $argon2id$v=19$m=65536,t=3,p=4$<salt>$<tag>

if (PasswordHasher::Verify(HashScheme::Argon2id, SecureString(attempt), stored)) {
    // 통과
}

// 파일 암호화 — 내부에서 PBKDF2 로 키를 파생합니다
FileVault::EncryptWithPassword("passphrase", "report.xlsx", "report.xlsx.enc");

// AEAD — 복호화는 변조를 값으로 알려줍니다
ByteArray plain;
if (AEADCipher::Decrypt(key, iv, cipher, tag, plain) == SKResult::AuthTagMismatch) {
    // 키가 틀렸거나 데이터가 바뀌었습니다
}
```

공개 API 전문: [`include/SecurityKit/`](include/SecurityKit/)

---

## 검증

**외부에서 공표된 벡터로 검사합니다.** 자기가 만든 해시를 자기가 다시 읽는 왕복 테스트는, 구현이 표준과 전혀 다른 값을 내도 전부 통과합니다. 이 라이브러리의 Argon2id 와 bcrypt 가 실제로 그 상태였고, 표준 벡터를 넣고 나서야 드러났습니다.

| 영역 | 검사 | 출처 |
|---|---:|---|
| SHA-2 · HMAC · AES-GCM · CSPRNG | 33건 | FIPS 180-4 · RFC 4231 · NIST CAVP |
| Argon2id · bcrypt · PBKDF2 | 43건 | RFC 9106 · jBCrypt/OpenBSD · RFC 7914 |
| SecureString · TOTP · JWT · Vault | 43건 | RFC 4648 · RFC 6238 |

```
Crypto:         33 통과
PasswordHasher: 43 통과
Misc:           43 통과
```

Release · Debug 양쪽에서 같은 119건이 통과합니다.

**기대값 자체도 CI 가 검증합니다.** 테스트가 통과한다는 것은 "구현이 `vectors.hpp` 와 일치한다"는 뜻일 뿐입니다. `vectors.hpp` 가 틀렸거나 누가 실패하는 테스트를 통과시키려고 기대값을 고치면 아무도 모릅니다. 그래서 CI 가 파이썬으로 15건을 다시 계산해 대조합니다. Argon2id 는 [독립 구현](.github/scripts/argon2_ref.py)을 함께 넣어 두었고, 그 구현은 먼저 RFC 9106 §5.3 공표 벡터를 바이트 단위로 재현하는지 스스로 확인합니다.

검증 소스: [`tests/`](tests/) · 자세한 내용: [Verification.md](docs/Verification.md)

---

## 문서

| 문서 | 내용 |
|---|---|
| [Verification.md](docs/Verification.md) | 무엇을 어떤 벡터로 확인했는지, 그 과정에서 찾은 결함 |
| [Design.md](docs/Design.md) | 모듈 구조와 설계 판단 |

---

## 빌드

| 플랫폼 | 컴파일러 |
|---|---|
| Windows 10/11 x64 | MSVC 2022 |
| macOS (Apple Silicon / Intel) | Clang |
| Linux x64 | GCC 11+ |

```bash
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release

# 검증 스위트까지 (기본 ON)
cmake -S . -B build -DSECURITYKIT_BUILD_TESTS=ON

# 예제까지
cmake -S . -B build -DSECURITYKIT_BUILD_EXAMPLES=ON
```

Mbed TLS 프리빌드 바이너리는 용량 때문에 이 공개 저장소에 포함하지 않았습니다.

## 라이선스

[LICENSE](LICENSE) 를 참고하세요 — 열람과 기술 검토는 허용하되, 사용 권한은 부여하지 않습니다.
