#pragma once

// 표준 헤더만 쓰는 최소 검증 하네스.
//
// SecurityKit 없이도 단독으로 컴파일된다. 공개 저장소에는 구현부가 빠져
// 있어 테스트를 실행할 수 없으므로, CI 는 적어도 이 헤더가 온전한지를
// 확인한다.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace skt {

inline int& Passed() { static int n = 0; return n; }
inline int& Failed() { static int n = 0; return n; }

inline std::string Hex(const std::vector<uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (uint8_t c : b) { s += d[c >> 4]; s += d[c & 0x0f]; }
    return s;
}

inline std::vector<uint8_t> FromHex(const std::string& s) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        const int h = nib(s[i]), l = nib(s[i + 1]);
        if (h < 0 || l < 0) break;
        out.push_back((uint8_t)((h << 4) | l));
    }
    return out;
}

inline std::vector<uint8_t> Bytes(const char* s) {
    return std::vector<uint8_t>(s, s + std::strlen(s));
}

inline void Report(bool ok, const char* what, const std::string& got,
                   const std::string& want) {
    if (ok) {
        ++Passed();
        std::printf("  [ok]   %s\n", what);
    } else {
        ++Failed();
        std::printf("  [FAIL] %s\n", what);
        if (!want.empty()) {
            std::printf("           기대: %s\n", want.c_str());
            std::printf("           실제: %s\n", got.c_str());
        }
    }
    std::fflush(stdout);
}

inline void CheckTrue(bool cond, const char* what) {
    Report(cond, what, cond ? "true" : "false", "");
}

inline void CheckHex(const std::vector<uint8_t>& got, const std::string& wantHex,
                     const char* what) {
    const std::string g = Hex(got);
    Report(g == wantHex, what, g, wantHex);
}

inline void CheckStr(const std::string& got, const std::string& want,
                     const char* what) {
    Report(got == want, what, got, want);
}

inline void Section(const char* name) {
    std::printf("\n%s\n", name);
    std::fflush(stdout);
}

inline int Finish(const char* suite) {
    std::printf("\n%s: %d 통과", suite, Passed());
    if (Failed() > 0) std::printf(", %d 실패", Failed());
    std::printf("\n");
    std::fflush(stdout);
    return Failed() == 0 ? 0 : 1;
}

} // namespace skt
