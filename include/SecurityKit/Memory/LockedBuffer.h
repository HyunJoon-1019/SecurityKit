#pragma once
#include "../SecurityKitTypes.h"
#include <cstddef>

namespace SecurityKit {

// 페이지 잠금 버퍼: OS 스왑 파일에 기록되지 않음
// Windows: VirtualLock, macOS: mlock
// 소멸 시 자동 zero-fill + 잠금 해제
class LockedBuffer {
public:
    explicit LockedBuffer(size_t size);
    ~LockedBuffer();

    LockedBuffer(const LockedBuffer&) = delete;
    LockedBuffer& operator=(const LockedBuffer&) = delete;

    LockedBuffer(LockedBuffer&& other) noexcept;
    LockedBuffer& operator=(LockedBuffer&& other) noexcept;

    uint8_t* Data()       { return data_; }
    const uint8_t* Data() const { return data_; }
    size_t   Size() const { return size_; }
    bool     IsLocked() const { return locked_; }

    void Clear(); // zero-fill (잠금은 유지)

private:
    uint8_t* data_   = nullptr;
    size_t   size_   = 0;
    bool     locked_ = false;

    void Wipe();
    void Cleanup() noexcept; // 소멸자와 operator= 공용 정리 루틴 (UB 없음)
};

} // namespace SecurityKit
