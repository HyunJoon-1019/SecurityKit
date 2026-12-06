#pragma once
#include "../SecurityKitTypes.h"
#include <string>
#include <vector>

namespace SecurityKit {

struct SandboxPolicy {
    bool denyNetworkAccess   = false;
    bool denyFileSystemWrite = false;
    bool denyRegistryWrite   = false; // Windows only
    bool limitMemoryMB       = false;
    size_t maxMemoryMB       = 512;
};

// 프로세스 권한 격리
// Windows: Job Object + Restricted Token
// macOS:   entitlement 기반 제한 (제한적 지원)
class Sandbox {
public:
    // 현재 프로세스에 정책 적용 (비가역적)
    static SKResult Apply(const SandboxPolicy& policy);

    // 자식 프로세스를 격리된 환경에서 실행
    static SKResult SpawnRestricted(const std::string&              exe,
                                    const std::vector<std::string>& args,
                                    const SandboxPolicy&            policy);
};

} // namespace SecurityKit
