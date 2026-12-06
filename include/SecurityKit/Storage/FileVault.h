#pragma once
#include "../SecurityKitTypes.h"
#include <string>

namespace SecurityKit {

// 파일 단위 AES-256-GCM 암호화/복호화
// 파일명.enc 형태로 저장, 무결성 태그 내장
class FileVault {
public:
    // 파일 암호화: srcPath → dstPath (dstPath 생략 시 srcPath + ".enc")
    static SKResult Encrypt(const ByteArray&   key,
                            const std::string& srcPath,
                            const std::string& dstPath = {});

    // 파일 복호화
    static SKResult Decrypt(const ByteArray&   key,
                            const std::string& srcPath,
                            const std::string& dstPath = {});

    // 패스워드 기반 (내부에서 PBKDF2로 키 파생)
    static SKResult EncryptWithPassword(const std::string& password,
                                        const std::string& srcPath,
                                        const std::string& dstPath = {});
    static SKResult DecryptWithPassword(const std::string& password,
                                        const std::string& srcPath,
                                        const std::string& dstPath = {});
};

} // namespace SecurityKit
