#!/usr/bin/env python3
"""RFC 9106 Argon2 독립 구현. SecurityKit 의 Argon2 를 교차 검증하는 데만 쓴다.

성능은 전혀 고려하지 않았다. RFC 공표 벡터(m=32KiB)를 재현하는 것이 목적이다.
"""
import hashlib
import struct

MASK64 = (1 << 64) - 1
BLOCK = 1024


def H(data, outlen):
    return hashlib.blake2b(data, digest_size=outlen).digest()


def le32(x):
    return struct.pack('<I', x)


def le64(x):
    return struct.pack('<Q', x)


def Hprime(X, T):
    """가변 길이 해시 H'."""
    if T <= 64:
        return H(le32(T) + X, T)
    r = (T + 31) // 32 - 2
    out = b''
    V = H(le32(T) + X, 64)
    out += V[:32]
    for _ in range(r - 1):
        V = H(V, 64)
        out += V[:32]
    last = T - 32 * r
    V = H(V, last)
    return out + V


def trunc(x):
    return x & 0xFFFFFFFF


def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK64


def GB(v, a, b, c, d):
    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    va = (va + vb + 2 * trunc(va) * trunc(vb)) & MASK64
    vd = rotr(vd ^ va, 32)
    vc = (vc + vd + 2 * trunc(vc) * trunc(vd)) & MASK64
    vb = rotr(vb ^ vc, 24)
    va = (va + vb + 2 * trunc(va) * trunc(vb)) & MASK64
    vd = rotr(vd ^ va, 16)
    vc = (vc + vd + 2 * trunc(vc) * trunc(vd)) & MASK64
    vb = rotr(vb ^ vc, 63)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def P(v):
    """16개 64비트 워드(=8개 16바이트 항목)에 대한 치환. 제자리 수정."""
    GB(v, 0, 4, 8, 12)
    GB(v, 1, 5, 9, 13)
    GB(v, 2, 6, 10, 14)
    GB(v, 3, 7, 11, 15)
    GB(v, 0, 5, 10, 15)
    GB(v, 1, 6, 11, 12)
    GB(v, 2, 7, 8, 13)
    GB(v, 3, 4, 9, 14)


def G(X, Y):
    """압축 함수. X, Y 는 1024바이트. 반환 1024바이트."""
    R = bytes(a ^ b for a, b in zip(X, Y))
    w = list(struct.unpack('<128Q', R))

    # 행 단위: i번째 행 = 워드 16i..16i+15
    for i in range(8):
        v = w[16 * i:16 * i + 16]
        P(v)
        w[16 * i:16 * i + 16] = v

    # 열 단위: i번째 열 = 각 행의 i번째 16바이트 항목 = 워드 (2i, 2i+1)
    for i in range(8):
        idx = []
        for row in range(8):
            idx.append(16 * row + 2 * i)
            idx.append(16 * row + 2 * i + 1)
        v = [w[k] for k in idx]
        P(v)
        for k, val in zip(idx, v):
            w[k] = val

    Z = struct.pack('<128Q', *w)
    return bytes(a ^ b for a, b in zip(Z, R))


ZERO = b'\x00' * BLOCK


def argon2(password, salt, t, m, p, taglen, secret=b'', ad=b'', atype=2):
    """atype: 0=Argon2d, 1=Argon2i, 2=Argon2id"""
    h0 = H(
        le32(p) + le32(taglen) + le32(m) + le32(t) + le32(0x13) + le32(atype) +
        le32(len(password)) + password +
        le32(len(salt)) + salt +
        le32(len(secret)) + secret +
        le32(len(ad)) + ad,
        64)

    mp = 4 * p * (m // (4 * p))        # 실제 블록 수
    q = mp // p                         # 레인당 열 수
    seg = q // 4                        # 세그먼트 길이

    B = [[None] * q for _ in range(p)]
    for i in range(p):
        B[i][0] = Hprime(h0 + le32(0) + le32(i), BLOCK)
        B[i][1] = Hprime(h0 + le32(1) + le32(i), BLOCK)

    for r in range(t):
        for s in range(4):
            # 데이터 독립 인덱싱이면 이 슬라이스의 (J1,J2) 를 미리 만든다
            indep = (atype == 1) or (atype == 2 and r == 0 and s < 2)
            for i in range(p):
                pseudo = []
                if indep:
                    ctr = 1
                    while len(pseudo) < seg:
                        inp = (le64(r) + le64(i) + le64(s) + le64(mp) +
                               le64(t) + le64(atype) + le64(ctr) +
                               b'\x00' * (BLOCK - 7 * 8))
                        blk = G(ZERO, G(ZERO, inp))
                        for k in range(0, BLOCK, 8):
                            j1 = struct.unpack('<I', blk[k:k + 4])[0]
                            j2 = struct.unpack('<I', blk[k + 4:k + 8])[0]
                            pseudo.append((j1, j2))
                        ctr += 1

                start = 0 if (r == 0 and s == 0) else 0
                for idx in range(seg):
                    j = s * seg + idx
                    if r == 0 and s == 0 and j < 2:
                        continue

                    prev = B[i][(j - 1) % q]

                    if indep:
                        j1, j2 = pseudo[idx]
                    else:
                        j1 = struct.unpack('<I', prev[0:4])[0]
                        j2 = struct.unpack('<I', prev[4:8])[0]

                    # 참조 레인
                    if r == 0 and s == 0:
                        lane = i
                    else:
                        lane = j2 % p

                    # 참조 가능 영역 크기 W
                    if r == 0:
                        if s == 0:
                            W = j - 1
                        elif lane == i:
                            W = j - 1
                        else:
                            W = s * seg - (1 if idx == 0 else 0)
                    else:
                        if lane == i:
                            W = q - seg + idx - 1
                        else:
                            W = q - seg - (1 if idx == 0 else 0)

                    # 시작 위치
                    if r == 0:
                        startpos = 0
                    else:
                        startpos = ((s + 1) % 4) * seg

                    x = (j1 * j1) >> 32
                    y = (W * x) >> 32
                    zz = W - 1 - y
                    ref = (startpos + zz) % q

                    new = G(prev, B[lane][ref])
                    if r == 0:
                        B[i][j] = new
                    else:
                        B[i][j] = bytes(a ^ b for a, b in zip(new, B[i][j]))

    C = B[0][q - 1]
    for i in range(1, p):
        C = bytes(a ^ b for a, b in zip(C, B[i][q - 1]))
    return Hprime(C, taglen)


if __name__ == '__main__':
    # RFC 9106 5.3 Argon2id 공표 벡터
    tag = argon2(password=b'\x01' * 32, salt=b'\x02' * 16,
                 t=3, m=32, p=4, taglen=32,
                 secret=b'\x03' * 8, ad=b'\x04' * 12, atype=2)
    want = bytes.fromhex('0d640df58d78766c08c037a34a8b53c9'
                         'd01ef0452d75b65eb52520e96b01e659')
    print('Argon2id RFC 9106 vector')
    print('  got :', tag.hex())
    print('  want:', want.hex())
    print('  MATCH:', tag == want)
