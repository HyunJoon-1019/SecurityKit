#pragma once
#include "../SecurityKitTypes.h"
#include <string>

namespace SecurityKit {

class SecureDelete {
public:
    // DoD 5220.22-M 3-pass overwrite 후 삭제
    static SKResult File(const std::string& path, int passes = 3);

    // 폴더 내 모든 파일 보안 삭제 후 폴더 제거
    static SKResult Directory(const std::string& path, int passes = 3);
};

} // namespace SecurityKit
