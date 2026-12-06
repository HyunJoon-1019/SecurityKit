#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <vector>

namespace SecurityKit {

struct CertInfo {
    std::string subject;
    std::string issuer;
    std::string notBefore;
    std::string notAfter;
    std::string thumbprintSHA256;
    bool        isSelfSigned = false;
    bool        isExpired    = false;
};

class CertValidator {
public:
    // PEM/DER 인증서 파싱
    static SKResult ParsePEM(const std::string& pem,  CertInfo& out);
    static SKResult ParseDER(const ByteArray&   der,  CertInfo& out);

    // 인증서 체인 검증 (시스템 루트 CA 기반)
    static SKResult VerifyChain(const std::string& pemCert, bool& outValid);

    // 유효기간 확인
    static bool IsExpired(const CertInfo& cert);

    // 인증서 핀닝: 예상 thumbprint와 일치하는지 확인
    static bool MatchesPin(const CertInfo& cert, const std::string& expectedSHA256);

#ifdef _WIN32
    // Windows 인증서 스토어에서 로드
    static SKResult LoadFromStore(const std::string& storeName,
                                  const std::string& subjectCN,
                                  CertInfo&          out);
#endif
};

} // namespace SecurityKit
