#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <vector>

namespace SecurityKit {

struct FileRecord {
    std::string path;
    std::string sha256Hex;
};

// 실행 파일/DLL 해시 기록 및 변조 탐지
class CodeIntegrity {
public:
    // 파일 SHA-256 계산
    static SKResult ComputeHash(const std::string& path, std::string& outHex);

    // 기준 해시 목록 저장 (AES-GCM 암호화)
    static SKResult SaveBaseline(const std::vector<FileRecord>& records,
                                 const std::string& baselinePath,
                                 const ByteArray&   key);

    // 현재 파일들을 기준 해시와 비교
    // outTampered: 변조된 파일 목록
    static SKResult Verify(const std::string&        baselinePath,
                           const ByteArray&           key,
                           std::vector<std::string>&  outTampered);

#ifdef _WIN32
    // Windows Authenticode 서명 검증
    static bool IsAuthenticodeSigned(const std::string& path);
#endif
};

} // namespace SecurityKit
