#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <vector>
#include <functional>

namespace SecurityKit {

struct ConnectionInfo {
    std::string localIP;
    uint16_t    localPort  = 0;
    std::string remoteIP;
    uint16_t    remotePort = 0;
    std::string state;     // ESTABLISHED, LISTEN, etc.
    uint32_t    pid        = 0;
    std::string processName;
};

struct GuardRule {
    std::string remoteIPPattern;   // 차단할 IP 패턴 ("192.168.*" 등)
    uint16_t    remotePort = 0;    // 0 = 모든 포트
    bool        alertOnly  = true; // false = 매칭 시 TCP 연결 강제 종료 시도
                                   // Windows: SetTcpEntry DELETE_TCB (SeNetworkPrivilege 필요)
                                   // macOS:   연결 보유 PID에 SIGTERM 전송 (root 불필요)
};

// 네트워크 연결 감시 + 이상 탐지
// CoreKit NetStat과 달리 룰 기반 경보 및 스냅샷 비교 기능 포함
class NetworkGuard {
public:
    // 현재 TCP/UDP 연결 목록 조회 (독립 구현, CoreKit 무관)
    static SKResult Snapshot(std::vector<ConnectionInfo>& out);

    // 룰 기반 이상 연결 탐지
    // onAlert: 룰에 매칭된 연결 콜백
    static SKResult Inspect(
        const std::vector<GuardRule>&                  rules,
        std::function<void(const ConnectionInfo&,
                           const GuardRule&)>          onAlert
    );

    // 두 스냅샷 비교 → 새로 생긴 연결 반환
    static std::vector<ConnectionInfo> Diff(
        const std::vector<ConnectionInfo>& before,
        const std::vector<ConnectionInfo>& after
    );
};

} // namespace SecurityKit
