// 나머지 모듈 검증 — SecureString · LockedBuffer · TOTP · JWT · FileVault

#include "test_harness.hpp"
#include "vectors.hpp"

#include "SecurityKit/Auth/JWT.h"
#include "SecurityKit/Auth/TOTP.h"
#include "SecurityKit/Crypto/SecureRandom.h"
#include "SecurityKit/Memory/LockedBuffer.h"
#include "SecurityKit/Memory/SecureString.h"
#include "SecurityKit/Storage/FileVault.h"
#include "SecurityKit/Storage/SecureDelete.h"

#include <cstdio>
#include <fstream>
#include <string>

using namespace SecurityKit;
using namespace skt;

namespace {

std::string TempPath(const char* name) {
    std::string base;
    if (const char* t = std::getenv("TEMP"))      base = t;
    else if (const char* t2 = std::getenv("TMPDIR")) base = t2;
    else                                           base = ".";
    return base + "/skit_" + name;
}

bool WriteFile(const std::string& path, const std::string& body) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(body.data(), (std::streamsize)body.size());
    return (bool)f;
}

std::string ReadFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    return std::string((std::istreambuf_iterator<char>(f)),
                        std::istreambuf_iterator<char>());
}

} // namespace

int main() {
    Section("SecureString");
    {
        SecureString s("hunter2");
        CheckTrue(s.size() == 7, "길이");
        CheckStr(s.ToStdString(), "hunter2", "내용");
        CheckTrue(!s.empty(), "비어 있지 않음");

        SecureString copy(s);
        CheckStr(copy.ToStdString(), "hunter2", "복사 생성");

        SecureString moved(std::move(copy));
        CheckStr(moved.ToStdString(), "hunter2", "이동 생성");

        SecureString assigned;
        assigned = s;
        CheckStr(assigned.ToStdString(), "hunter2", "복사 대입");

        s.Clear();
        CheckTrue(s.empty() && s.size() == 0, "Clear 후 빈값");

        SecureString empty("");
        CheckTrue(empty.empty(), "빈 문자열");

        // UTF-8 이 바이트 그대로 보존되어야 한다
        SecureString ko("\xed\x95\x9c\xea\xb8\x80");
        CheckTrue(ko.size() == 6, "UTF-8 한글 6바이트 보존");
    }

    Section("LockedBuffer");
    {
        LockedBuffer buf(64);
        CheckTrue(buf.Size() == 64, "크기");
        CheckTrue(buf.Data() != nullptr, "메모리 확보");
        CheckTrue(buf.IsLocked(), "페이지 잠김 (실패 시 OS 권한 문제)");

        for (size_t i = 0; i < buf.Size(); ++i) buf.Data()[i] = (uint8_t)(i + 1);
        buf.Clear();
        bool zeroed = true;
        for (size_t i = 0; i < buf.Size(); ++i)
            if (buf.Data()[i] != 0) { zeroed = false; break; }
        CheckTrue(zeroed, "Clear 가 0 으로 덮음");

        LockedBuffer moved(std::move(buf));
        CheckTrue(moved.Size() == 64 && moved.Data() != nullptr, "이동 생성");
    }

    Section("Base32 — RFC 4648 알파벳");
    {
        ByteArray out;
        CheckTrue(TOTP::DecodeBase32(skv::kBase32In, out) == SKResult::Ok,
                  "디코딩 성공");
        CheckHex(out, skv::kBase32Out, "디코딩 값");

        ByteArray bad;
        CheckTrue(TOTP::DecodeBase32("0189!!", bad) != SKResult::Ok,
                  "알파벳 밖 문자 거부");
    }

    Section("TOTP — RFC 6238");
    {
        ByteArray secret;
        TOTP::DecodeBase32(skv::kBase32In, secret);

        const std::string otp = TOTP::Generate(secret);
        CheckTrue(otp.size() == 6, "기본 6자리");
        bool digits = !otp.empty();
        for (char c : otp) if (c < '0' || c > '9') digits = false;
        CheckTrue(digits, "숫자만");
        CheckTrue(TOTP::Verify(secret, otp), "방금 만든 코드 검증");
        CheckTrue(!TOTP::Verify(secret, "000000", 0), "임의 코드는 대체로 거부");

        const std::string otp8 = TOTP::Generate(secret, 8);
        CheckTrue(otp8.size() == 8, "8자리 지정");
        CheckTrue(TOTP::Verify(secret, otp8, 1, 8), "  └ 8자리 검증");

        ByteArray other;
        SecureRandom::Fill(other, 20);
        CheckTrue(!TOTP::Verify(other, otp), "다른 시크릿으로는 거부");
    }

    Section("JWT — HS256 왕복");
    {
        ByteArray secret;
        SecureRandom::Fill(secret, 32);

        JWTClaims in;
        in.data["sub"]  = "1234567890";
        in.data["name"] = "portfolio";
        in.hasExp = true;
        in.exp = std::chrono::system_clock::now() + std::chrono::hours(1);

        std::string token;
        CheckTrue(JWT::Sign(JWTAlgo::HS256, secret, in, token) == SKResult::Ok,
                  "서명");
        // header.payload.signature
        CheckTrue(std::count(token.begin(), token.end(), '.') == 2,
                  "  └ 점 두 개로 구분된 3부분");

        JWTClaims out;
        CheckTrue(JWT::Verify(JWTAlgo::HS256, secret, token, out) == SKResult::Ok,
                  "검증");
        CheckStr(out.data["sub"], "1234567890", "  └ sub 클레임 복원");
        CheckStr(out.data["name"], "portfolio", "  └ name 클레임 복원");

        ByteArray wrong;
        SecureRandom::Fill(wrong, 32);
        JWTClaims nope;
        CheckTrue(JWT::Verify(JWTAlgo::HS256, wrong, token, nope) != SKResult::Ok,
                  "다른 키로는 거부");

        // 서명 한 글자만 바꿔도 거부되어야 한다
        std::string tampered = token;
        tampered[tampered.size() - 1] = (tampered.back() == 'A') ? 'B' : 'A';
        nope = JWTClaims{};
        CheckTrue(JWT::Verify(JWTAlgo::HS256, secret, tampered, nope) != SKResult::Ok,
                  "서명 변조 거부");

        // 이미 만료된 토큰
        JWTClaims expired;
        expired.data["sub"] = "x";
        expired.hasExp = true;
        expired.exp = std::chrono::system_clock::now() - std::chrono::hours(1);
        std::string expToken;
        JWT::Sign(JWTAlgo::HS256, secret, expired, expToken);
        JWTClaims parsed;
        CheckTrue(JWT::Verify(JWTAlgo::HS256, secret, expToken, parsed)
                      == SKResult::TokenExpired,
                  "만료 토큰 → TokenExpired");
    }

    Section("FileVault — 암호 기반 파일 왕복");
    {
        const std::string src = TempPath("vault_src.txt");
        const std::string enc = TempPath("vault_src.txt.enc");
        const std::string dec = TempPath("vault_dec.txt");
        const std::string body = "실전 데이터 — 한글과 ASCII 가 섞인 내용\n";

        CheckTrue(WriteFile(src, body), "원본 작성");
        CheckTrue(FileVault::EncryptWithPassword("pw-correct", src, enc)
                      == SKResult::Ok, "암호화");

        const std::string cipher = ReadFile(enc);
        CheckTrue(!cipher.empty(), "  └ 결과 파일 생성");
        CheckTrue(cipher.find(body) == std::string::npos,
                  "  └ 평문이 그대로 남아 있지 않음");

        CheckTrue(FileVault::DecryptWithPassword("pw-correct", enc, dec)
                      == SKResult::Ok, "복호화");
        CheckStr(ReadFile(dec), body, "  └ 내용 일치");

        const std::string dec2 = TempPath("vault_dec2.txt");
        CheckTrue(FileVault::DecryptWithPassword("pw-wrong", enc, dec2)
                      != SKResult::Ok, "틀린 암호 거부");

        std::remove(src.c_str()); std::remove(enc.c_str());
        std::remove(dec.c_str()); std::remove(dec2.c_str());
    }

    Section("SecureDelete");
    {
        const std::string path = TempPath("wipe_me.txt");
        CheckTrue(WriteFile(path, std::string(4096, 'A')), "대상 파일 작성");
        CheckTrue(SecureDelete::File(path, 3) == SKResult::Ok, "3패스 삭제");
        std::ifstream check(path);
        CheckTrue(!check.good(), "  └ 파일이 사라짐");
        CheckTrue(SecureDelete::File(TempPath("no_such_file"), 1) != SKResult::Ok,
                  "없는 파일은 오류");
    }

    return Finish("Misc");
}
