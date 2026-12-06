# 설계

SecurityKit 은 애플리케이션이 직접 다뤄야 하는 보안 기능을 모은
C++17 정적 라이브러리입니다. 암호 primitive 는 Mbed TLS 4.1.0 의 PSA
Crypto API 에 맡기고, PSA 에 없는 것만 직접 구현합니다.

---

## 계층

```
  애플리케이션
      │
      ├─ Auth      PasswordHasher · TOTP · JWT
      ├─ Storage   FileVault · PasswordVault · SecureDelete
      ├─ Audit     AuditLog · CodeIntegrity
      ├─ Defense   AntiDebug · Sandbox
      ├─ Network   CertValidator · NetworkGuard
      │
      ├─ Crypto    AEADCipher · Hash · AsymCrypto · SecureRandom
      ├─ Memory    SecureString · LockedBuffer
      │
      └─ Mbed TLS 4.1.0 (PSA Crypto)        ← 라이브러리에 병합
```

위쪽 다섯 분류는 아래쪽 `Crypto` · `Memory` 위에 올라갑니다. `FileVault` 는
자기 암호를 직접 구현하지 않고 `AEADCipher` 와 PBKDF2 를 씁니다.
`AuditLog` 의 체인은 `Hash` 를 씁니다.

---

## 오류를 값으로 돌려준다

```cpp
enum class SKResult {
    Ok = 0,
    InvalidArgument, InvalidKeySize, InvalidIVSize,
    AuthTagMismatch,     // 복호화 시 변조 감지
    BufferTooSmall, RandomFailure, CryptoError,
    IOError, NotSupported, MemoryLockFailed,
    TokenExpired,        // 토큰이 유효하나 유효기간 초과
};
```

예외를 던지지 않습니다. 암호 함수에서 실패는 예외적인 사건이 아니라 정상적인
결과입니다. 특히 두 값은 "오류"로 뭉뚱그리면 안 됩니다.

- `AuthTagMismatch` — 키가 틀렸거나 데이터가 변조되었습니다. 호출부는 이것을
  단순 실패와 구분해서 다뤄야 합니다.
- `TokenExpired` — 서명은 유효하고 유효기간만 지났습니다. 갱신 흐름으로
  보낼지 거부할지는 애플리케이션이 정합니다.

---

## 패스워드는 `SecureString` 으로만 받는다

```cpp
static SKResult Hash(HashScheme scheme,
                     const SecureString& password,
                     std::string& outHash);
```

`std::string` 은 소멸할 때 내용을 지우지 않습니다. 해제된 힙에 평문이 남고,
그 메모리는 코어 덤프와 스왑 파일에도 들어갑니다. 패스워드를 받는 모든 API 가
`SecureString` 을 요구해, 호출부가 평문을 `std::string` 에 담아 두면 타입
단계에서 걸립니다.

`SecureString` 은 소멸 시 메모리를 0 으로 덮습니다. 더 강한 보장이 필요하면
`LockedBuffer` 가 페이지를 잠가(`VirtualLock` / `mlock`) 스왑으로 나가는 것을
막습니다.

---

## 직접 구현한 것과 맡긴 것

| | 어디서 | 왜 |
|---|---|---|
| AES-GCM · SHA-2 · HMAC · X25519 · CSPRNG | Mbed TLS PSA | 검증된 구현이 있고, 직접 쓸 이유가 없습니다 |
| PBKDF2 | Mbed TLS PSA 키 유도 | 같음 |
| **Argon2id / Argon2i / Argon2d** | 직접 | PSA 에 Argon2 가 없습니다 |
| **bcrypt** | 직접 | 같음. BLAKE2b 와 EksBlowfish 부터 |

Argon2 와 bcrypt 는 PSA 가 제공하지 않아 RFC 9106 과 OpenBSD 구현을 보고
직접 작성했습니다. 그만큼 검증이 중요해서, 이 둘은 외부 공표 벡터로만
판정합니다 — 자세한 내용과 그 과정에서 찾은 결함은
[Verification.md](Verification.md) 에 있습니다.

---

## Mbed TLS 를 라이브러리에 병합한다

빌드가 끝나면 `SecurityKit.lib` 하나 안에 `mbedtls` · `mbedx509` ·
`mbedcrypto` 가 들어 있습니다(fat lib). 플랫폼별로 `lib.exe` · `libtool` ·
`ar -M` 를 씁니다.

소비자가 Mbed TLS 를 따로 챙기지 않아도 되고, 소비자 쪽에 다른 버전의
Mbed TLS 가 있어도 섞이지 않습니다.

## 헤더와 라이브러리를 한 벌로 고정한다

비공개 저장소는 `ThirdParty/` 전체를 `.gitignore` 하면서 Mbed TLS 4.1.0
스냅샷만 예외로 포함합니다. 헤더와 라이브러리가 서로 다른 빌드에서 온
조합이면 구조체 크기가 어긋나고, 그러면 `psa_*_init()` 이 할당 범위 밖을
덮어씁니다. 링크는 이름으로만 맞으므로 빌드는 조용히 성공합니다.

이 저장소에서 실제로 일어난 일이고, 증상과 수치는
[Verification.md](Verification.md#헤더와-라이브러리가-어긋나면) 에 적었습니다.

---

## 플랫폼 차이

| | Windows | macOS | Linux |
|---|---|---|---|
| 페이지 잠금 | `VirtualLock` | `mlock` | `mlock` |
| CSPRNG | `BCryptGenRandom` | `/dev/urandom` | `/dev/urandom` |
| 디버거 감지 | `CheckRemoteDebuggerPresent` 등 | `sysctl` `P_TRACED` | `/proc/self/status` |
| 인증서 저장소 | `crypt32` | Security.framework | 파일 기반 |

플랫폼 분기는 구현부에만 있습니다. 공개 헤더에 나타나는 `#ifdef` 는
플랫폼마다 쓸 수 있는 기능이 다른 세 곳(`AntiDebug` · `CodeIntegrity` ·
`CertValidator`)의 선언뿐이고, 모든 공개 헤더는 Linux GCC 에서 C++17 로
컴파일됩니다(CI 가 매 푸시마다 확인합니다).
