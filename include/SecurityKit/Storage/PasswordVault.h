#pragma once
#include "../SecurityKitTypes.h"
#include "../Memory/SecureString.h"
#include <string>
#include <vector>
#include <optional>

namespace SecurityKit {

struct VaultEntry {
    std::string   id;
    std::string   label;
    std::string   username;
    SecureString  password;
    std::string   notes;
};

// 마스터 패스워드 기반 AES-256-GCM 암호화 자격증명 저장소
// 저장 포맷: [salt(32)][iv(12)][ciphertext][tag(16)]
class PasswordVault {
public:
    explicit PasswordVault(const std::string& filePath);

    // 볼트 열기/잠금
    SKResult Open(const SecureString& masterPassword);
    void     Lock();
    bool     IsOpen() const { return isOpen_; }

    // CRUD
    SKResult Add(const VaultEntry& entry);
    SKResult Update(const VaultEntry& entry);
    SKResult Remove(const std::string& id);

    std::optional<VaultEntry>    Find(const std::string& id) const;
    std::vector<VaultEntry>      List() const;

    // 변경사항을 파일에 저장
    SKResult Save();

private:
    std::string              filePath_;
    ByteArray                masterKey_; // PBKDF2 파생 키, Lock() 시 zero-fill
    std::vector<VaultEntry>  entries_;
    bool                     isOpen_ = false;

    SKResult Serialize(ByteArray& out) const;
    SKResult Deserialize(const ByteArray& in);

    ByteArray salt_; // Open() 시 파생에 사용한 salt — Save()에서 재사용 (키 일관성 유지)
};

} // namespace SecurityKit
