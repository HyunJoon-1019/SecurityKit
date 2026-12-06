#pragma once

namespace SecurityKit {

class AntiDebug {
public:
    // 디버거 부착 여부 탐지
    static bool IsDebuggerAttached();

    // 원격 디버거(WinDbg, x64dbg 등) 탐지
    static bool IsRemoteDebuggerPresent();

    // 디버거 감지 시 프로세스 종료
    static void TerminateIfDebugged();

#ifdef _WIN32
    // NtQueryInformationProcess 기반 심층 탐지
    static bool IsDebuggerPresentNt();
    // 타이밍 기반 탐지 (디버거 존재 시 실행 지연 발생)
    static bool IsTimingAnomalyDetected();
#elif defined(__APPLE__)
    // 타이밍 기반 탐지 (clock_gettime/CLOCK_MONOTONIC)
    static bool IsTimingAnomalyDetected();
#endif
};

} // namespace SecurityKit
