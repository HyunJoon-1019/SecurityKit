#pragma once

// Phase 1 - Foundation
#include "SecurityKitTypes.h"
#include "Crypto/SecureRandom.h"
#include "Crypto/AEADCipher.h"
#include "Crypto/Hash.h"
#include "Crypto/AsymCrypto.h"
#include "Memory/SecureString.h"
#include "Memory/LockedBuffer.h"

// Phase 2 - Application
#include "Auth/PasswordHasher.h"
#include "Auth/TOTP.h"
#include "Auth/JWT.h"
#include "Storage/FileVault.h"
#include "Storage/SecureDelete.h"
#include "Storage/PasswordVault.h"

// Phase 3 - Audit & Integrity
#include "Audit/AuditLog.h"
#include "Audit/CodeIntegrity.h"

// Phase 4 - Advanced Defense
#include "Defense/AntiDebug.h"
#include "Defense/Sandbox.h"
#include "Network/CertValidator.h"
#include "Network/NetworkGuard.h"
