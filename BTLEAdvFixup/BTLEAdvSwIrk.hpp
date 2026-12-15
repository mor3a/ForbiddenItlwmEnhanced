// Software IRK / RPA resolver (-btleadvswirk): keeps Intel 8087:0AAA's hardware resolving list untouched
// (avoiding both HWError 12 on A2DP and status 702 on outgoing LE Extended Create Connection), resolves peer
// RPAs in kernel using FIPS 197 AES-128 ah(IRK, prand), injects the resolved live RPA into the controller's
// Filter Accept List, and rewrites LE Enhanced Connection Complete (0x3E/0x0A) back to the identity address.
// Kernel-free header for host unit testing.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace BTLEAdv {

enum : uint16_t {
    kOpFalClear = 0x2010,
    kOpFalAdd = 0x2011,
    kOpFalRemove = 0x2012,
};

enum : uint8_t {
    kEvtLeMetaSw = 0x3e,
    kLeSubAdvReport = 0x02,
    kLeSubEnhancedConnComplete = 0x0a,
    kLeSubExtAdvReport = 0x0d,
};

inline uint8_t aesXtime(uint8_t x) {
    return uint8_t((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

inline void aes128EncryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    static const uint8_t sbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    };
    static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

    uint8_t rk[176];
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; ++i) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1) * 4, 4);
        if ((i % 4) == 0) {
            const uint8_t tmp = t[0];
            t[0] = sbox[t[1]] ^ rcon[i / 4 - 1];
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[tmp];
        }
        for (int j = 0; j < 4; ++j)
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
    }

    uint8_t s[16];
    for (int i = 0; i < 16; ++i)
        s[i] = in[i] ^ rk[i];

    for (int round = 1; round <= 10; ++round) {
        for (int i = 0; i < 16; ++i)
            s[i] = sbox[s[i]];
        // ShiftRows
        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 10) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = s + c * 4;
                const uint8_t a = col[0], b = col[1], c2 = col[2], d = col[3];
                const uint8_t x = a ^ b ^ c2 ^ d;
                col[0] ^= x ^ aesXtime(a ^ b);
                col[1] ^= x ^ aesXtime(b ^ c2);
                col[2] ^= x ^ aesXtime(c2 ^ d);
                col[3] ^= x ^ aesXtime(d ^ a);
            }
        }
        const uint8_t *rkp = rk + round * 16;
        for (int i = 0; i < 16; ++i)
            s[i] ^= rkp[i];
    }
    memcpy(out, s, 16);
}

// Bluetooth Core Spec Vol 3, Part H, 2.2.2: ah(k, r)
// irkLe and rpaLe are in HCI little-endian byte order.
inline bool matchRpa(const uint8_t irkLe[16], const uint8_t rpaLe[6]) {
    if ((rpaLe[5] & 0xc0) != 0x40)
        return false;
    uint8_t key[16];
    for (int i = 0; i < 16; ++i)
        key[i] = irkLe[15 - i];
    uint8_t pt[16] {};
    pt[13] = rpaLe[5];
    pt[14] = rpaLe[4];
    pt[15] = rpaLe[3];
    uint8_t ct[16] {};
    aes128EncryptBlock(key, pt, ct);
    return ct[13] == rpaLe[2] && ct[14] == rpaLe[1] && ct[15] == rpaLe[0];
}

struct SwIrkEntry {
    bool used;
    uint8_t idType;
    uint8_t idAddr[6];
    uint8_t irk[16];
    bool hasRpa;
    uint8_t lastRpa[6];
    bool injectedInFal;
    uint8_t falRpa[6];
};

struct SwIrkTable {
    static constexpr size_t kCap = 16;
    SwIrkEntry entries[kCap];

    static bool isZero(const uint8_t irk[16]) {
        uint8_t acc = 0;
        for (size_t i = 0; i < 16; ++i)
            acc |= irk[i];
        return acc == 0;
    }

    size_t count() const {
        size_t n = 0;
        for (const auto &e : entries)
            if (e.used)
                ++n;
        return n;
    }

    void clear() {
        memset(entries, 0, sizeof(entries));
    }

    void clearFalFlags() {
        for (auto &e : entries)
            e.injectedInFal = false;
    }

    SwIrkEntry *findByIdentity(uint8_t idType, const uint8_t idAddr[6]) {
        for (auto &e : entries) {
            if (e.used && e.idType == (idType ? 1 : 0) && memcmp(e.idAddr, idAddr, 6) == 0)
                return &e;
        }
        return nullptr;
    }

    bool add(uint8_t idType, const uint8_t idAddr[6], const uint8_t irk[16]) {
        if (!idAddr || !irk || isZero(irk))
            return false;
        const uint8_t normType = idType ? 1 : 0;
        if (SwIrkEntry *existing = findByIdentity(normType, idAddr)) {
            if (memcmp(existing->irk, irk, 16) != 0) {
                memcpy(existing->irk, irk, 16);
                existing->hasRpa = false;
            }
            return true;
        }
        for (auto &e : entries) {
            if (!e.used) {
                memset(&e, 0, sizeof(e));
                e.used = true;
                e.idType = normType;
                memcpy(e.idAddr, idAddr, 6);
                memcpy(e.irk, irk, 16);
                return true;
            }
        }
        return false;
    }

    bool remove(uint8_t idType, const uint8_t idAddr[6]) {
        if (!idAddr)
            return false;
        if (SwIrkEntry *e = findByIdentity(idType, idAddr)) {
            memset(e, 0, sizeof(*e));
            return true;
        }
        return false;
    }

    SwIrkEntry *resolveRpa(const uint8_t rpa[6], bool *newlyResolved = nullptr) {
        if (newlyResolved)
            *newlyResolved = false;
        if (!rpa || (rpa[5] & 0xc0) != 0x40)
            return nullptr;
        for (auto &e : entries) {
            if (e.used && e.hasRpa && memcmp(e.lastRpa, rpa, 6) == 0)
                return &e;
        }
        for (auto &e : entries) {
            if (e.used && matchRpa(e.irk, rpa)) {
                memcpy(e.lastRpa, rpa, 6);
                e.hasRpa = true;
                if (newlyResolved)
                    *newlyResolved = true;
                return &e;
            }
        }
        return nullptr;
    }

    SwIrkEntry *observeAdvEvent(const uint8_t *event, size_t size, bool *newlyResolved = nullptr) {
        if (newlyResolved)
            *newlyResolved = false;
        if (!event || event[0] != kEvtLeMetaSw || size < 4)
            return nullptr;
        if (event[2] == kLeSubExtAdvReport && size >= 13) {
            const uint16_t eventType = uint16_t(event[4] | (event[5] << 8));
            const uint8_t addrType = event[6];
            if ((eventType & 1) && addrType == 0x01)
                return resolveRpa(event + 7, newlyResolved);
        } else if (event[2] == kLeSubAdvReport && size >= 12) {
            const uint8_t eventType = event[4];
            const uint8_t addrType = event[5];
            if (eventType <= 1 && addrType == 0x01)
                return resolveRpa(event + 6, newlyResolved);
        }
        return nullptr;
    }

    bool rewriteEnhancedConnComplete(uint8_t *event, size_t size) {
        if (!event || size < 26 || event[0] != kEvtLeMetaSw || event[2] != kLeSubEnhancedConnComplete)
            return false;
        if (event[3] != 0x00 || event[7] != 0x01 || (event[13] & 0xc0) != 0x40)
            return false;
        SwIrkEntry *e = resolveRpa(event + 8, nullptr);
        if (!e)
            return false;
        memcpy(event + 20, event + 8, 6);
        event[7] = (e->idType == 0) ? 0x02 : 0x03;
        memcpy(event + 8, e->idAddr, 6);
        return true;
    }
};

}  // namespace BTLEAdv
