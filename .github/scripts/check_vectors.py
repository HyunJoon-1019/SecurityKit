#!/usr/bin/env python3
"""tests/vectors.hpp 에 박힌 값들이 정말 표준 값인지 다시 계산해 확인한다.

테스트가 통과한다는 것은 "구현이 vectors.hpp 와 일치한다" 는 뜻일 뿐이다.
vectors.hpp 자체가 틀렸거나, 실패하는 테스트를 통과시키려고 누가 기대값을
고쳐 버리면 아무도 눈치채지 못한다. 그래서 CI 가 기대값 쪽을 따로 검증한다.

파이썬 표준 라이브러리로 재현할 수 있는 것:
  SHA-256 / SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256, Base32

Argon2id 는 같은 폴더의 argon2_ref.py 로 재현한다. 그 구현은 먼저 RFC 9106
5.3 공표 벡터를 바이트 단위로 재현하는지 스스로 확인한다.

재현하지 않는 것:
  AES-256-GCM  NIST CAVP 값을 그대로 옮긴 것. 표준 라이브러리에 GCM 이 없다.
  bcrypt       jBCrypt / OpenBSD 가 공표한 값을 그대로 옮긴 것.
"""
import base64
import binascii
import hashlib
import hmac
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
VECTORS = os.path.join(ROOT, 'tests', 'vectors.hpp')

# 로컬 콘솔(한국어 Windows 는 CP949)에서도 그대로 돌아가야 한다.
try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

sys.path.insert(0, HERE)
import argon2_ref  # noqa: E402


class Checker:
    def __init__(self):
        self.ok = 0
        self.bad = 0

    def check(self, label, got, want):
        if got == want:
            self.ok += 1
            print('  ok      {}'.format(label))
        else:
            self.bad += 1
            print('  MISMATCH {}'.format(label))
            print('            vectors.hpp: {}'.format(want))
            print('            재계산      : {}'.format(got))


def read_source():
    with open(VECTORS, encoding='utf-8') as f:
        return f.read()


def cstr(src, name):
    """constexpr const char* name = "a" "b"; 를 이어붙여 돌려준다."""
    m = re.search(r'\b' + re.escape(name) + r'\s*=\s*((?:\s*"(?:[^"\\]|\\.)*")+)\s*;',
                  src)
    if not m:
        raise SystemExit('vectors.hpp 에서 {} 를 찾지 못했습니다.'.format(name))
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))
    return ''.join(parts)


def unescape(s):
    """\\xNN 만 처리한다. vectors.hpp 가 UTF-8 바이트를 그렇게 적어 둔다."""
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s) and s[i + 1] == 'x':
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        else:
            out.append(ord(s[i]))
            i += 1
    return bytes(out)


def table(src, name):
    """constexpr X name[] = { {...}, {...} }; 안의 문자열 쌍을 뽑는다."""
    m = re.search(r'\b' + re.escape(name) + r'\s*\[\s*\]\s*=\s*\{(.*?)\n\};',
                  src, re.S)
    if not m:
        raise SystemExit('vectors.hpp 에서 {}[] 를 찾지 못했습니다.'.format(name))
    rows = []
    for row in re.finditer(r'\{(.*?)\}', m.group(1), re.S):
        # 주석을 먼저 걷어낸다. vectors.hpp 는 UTF-8 바이트 옆에 사람이
        # 읽을 글자를 따옴표로 적어 두는데, 그게 문자열로 잡히면 안 된다.
        body = re.sub(r'//[^\n]*', '', row.group(1))
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', body)
        if len(parts) >= 2:
            rows.append((parts[0], ''.join(parts[1:])))
    return rows


def b64_nopad(b):
    return base64.b64encode(b).decode().rstrip('=')


def b64_decode_any(s):
    return base64.b64decode(s + '=' * (-len(s) % 4))


def main():
    src = read_source()
    c = Checker()

    print('SHA-2 (FIPS 180-4)')
    c.check('SHA-256("abc")',  hashlib.sha256(b'abc').hexdigest(),
            cstr(src, 'kSha256Abc'))
    c.check('SHA-256("")',     hashlib.sha256(b'').hexdigest(),
            cstr(src, 'kSha256Empty'))
    c.check('SHA-512("abc")',  hashlib.sha512(b'abc').hexdigest(),
            cstr(src, 'kSha512Abc'))

    print('\nHMAC-SHA256 (RFC 4231)')
    key1 = binascii.unhexlify(cstr(src, 'kHmacSha256Case1Key'))
    c.check('1번 케이스',
            hmac.new(key1, b'Hi There', hashlib.sha256).hexdigest(),
            cstr(src, 'kHmacSha256Case1'))
    c.check('2번 케이스',
            hmac.new(b'Jefe', b'what do ya want for nothing?',
                     hashlib.sha256).hexdigest(),
            cstr(src, 'kHmacSha256Case2'))

    print('\nPBKDF2-HMAC-SHA256 (RFC 7914)')
    c.check('passwd / salt / c=1 / 64바이트',
            hashlib.pbkdf2_hmac('sha256', b'passwd', b'salt', 1, 64).hex(),
            cstr(src, 'kPbkdf2Passwd1'))

    print('\nPBKDF2 — 테스트가 쓰는 PHC 문자열')
    # test_password.cpp 안의 $pbkdf2-sha256$iter$salt$key 를 전부 재계산한다.
    with open(os.path.join(ROOT, 'tests', 'test_password.cpp'),
              encoding='utf-8') as f:
        tests_src = f.read()
    phcs = re.findall(r'"\$pbkdf2-sha256\$(\d+)\$([^$"]+)\$([^$"]+)"', tests_src)
    pws = re.findall(r'PBKDF2_SHA256,\s*"([^"]*)"', tests_src)
    if not phcs:
        raise SystemExit('test_password.cpp 에서 PBKDF2 PHC 문자열을 못 찾았습니다.')
    for (iters, salt_b64, key_b64), pw in zip(phcs, pws):
        salt = b64_decode_any(salt_b64)
        want = b64_decode_any(key_b64)
        got = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, int(iters),
                                  len(want))
        c.check('{} / {} / c={}'.format(pw, salt.decode('utf-8', 'replace'), iters),
                got.hex(), want.hex())

    print('\nArgon2id — 독립 구현 자체 검증 (RFC 9106 5.3)')
    rfc = argon2_ref.argon2(password=b'\x01' * 32, salt=b'\x02' * 16,
                            t=3, m=32, p=4, taglen=32,
                            secret=b'\x03' * 8, ad=b'\x04' * 12, atype=2)
    c.check('공표 벡터 재현', rfc.hex(),
            '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659')
    if c.bad:
        print('\n독립 구현이 RFC 벡터를 재현하지 못했습니다. '
              '아래 대조는 의미가 없으므로 중단합니다.')
        return 1

    print('\nArgon2id — vectors.hpp 의 PHC 문자열')
    for pw_raw, phc in table(src, 'kArgon2id'):
        m = re.match(r'\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$(.+)$',
                     phc)
        if not m:
            c.bad += 1
            print('  PARSE FAIL {}'.format(phc))
            continue
        mem, t, p, salt_b64, tag_b64 = m.groups()
        pw = unescape(pw_raw)
        salt = b64_decode_any(salt_b64)
        want = b64_decode_any(tag_b64)
        got = argon2_ref.argon2(pw, salt, int(t), int(mem), int(p), len(want))
        c.check('m={},t={},p={} pw={!r}'.format(mem, t, p, pw),
                b64_nopad(got), b64_nopad(want))

    print('\nArgon2id — 패딩 붙은 예전 형태')
    padded = cstr(src, 'kArgon2idPadded')
    # '$' 로 끊은 각 필드의 꼬리 '=' 만 뗀다. v=19 / m=32 의 '=' 는 둔다.
    stripped = '$'.join(f.rstrip('=') for f in padded.split('$'))
    c.check("패딩을 떼면 무패딩 벡터와 같음",
            stripped,
            table(src, 'kArgon2id')[0][1])

    print('\nBase32 (RFC 4648)')
    c.check('디코딩 값',
            base64.b32decode(cstr(src, 'kBase32In')).hex(),
            cstr(src, 'kBase32Out'))

    print('\n재현하지 않는 벡터 (출처만 기록)')
    for name, where in (('AES-256-GCM 태그', 'NIST CAVP gcmEncryptExtIV256'),
                        ('bcrypt 4건',      'jBCrypt / OpenBSD 공표 벡터')):
        print('  skip    {} — {}'.format(name, where))

    print('---')
    print('재계산 {}건 일치, {}건 불일치'.format(c.ok, c.bad))
    return 1 if c.bad else 0


if __name__ == '__main__':
    sys.exit(main())
