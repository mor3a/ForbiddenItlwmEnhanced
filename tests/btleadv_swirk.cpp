#include <cassert>
#include <cstdio>
#include <cstring>
#include "../BTLEAdvFixup/BTLEAdvSwIrk.hpp"

int main() {
    const uint8_t fipsKey[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t fipsIn[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    const uint8_t fipsExpected[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint8_t out[16] = {};
    BTLEAdv::aes128EncryptBlock(fipsKey, fipsIn, out);
    assert(memcmp(out, fipsExpected, 16) == 0);

    const uint8_t irkLe[16] = {
        0x9b,0x7d,0x39,0x0a,0xa6,0x10,0x10,0x34,
        0x05,0xad,0xc8,0x57,0xa3,0x34,0x02,0xec
    };
    const uint8_t rpaLe[6] = {0xaa, 0xfb, 0x0d, 0x94, 0x81, 0x70};
    assert(BTLEAdv::matchRpa(irkLe, rpaLe));

    uint8_t badRpa[6] = {0xab, 0xfb, 0x0d, 0x94, 0x81, 0x70};
    assert(!BTLEAdv::matchRpa(irkLe, badRpa));

    BTLEAdv::SwIrkTable tbl{};
    const uint8_t idAddr[6] = {0x86, 0x9c, 0x44, 0x39, 0xd0, 0x60};
    assert(tbl.add(0x00, idAddr, irkLe));
    assert(tbl.count() == 1);

    uint8_t extAdv[16] = {0x3e, 14, 0x0d, 1, 0x13, 0x00, 0x01};
    memcpy(extAdv + 7, rpaLe, 6);
    bool newly = false;
    auto *found = tbl.observeAdvEvent(extAdv, sizeof(extAdv), &newly);
    assert(found != nullptr && newly);
    assert(memcmp(found->lastRpa, rpaLe, 6) == 0);

    uint8_t connEvt[33] = {};
    connEvt[0] = 0x3e;
    connEvt[1] = 31;
    connEvt[2] = 0x0a;
    connEvt[3] = 0x00;
    connEvt[7] = 0x01;
    memcpy(connEvt + 8, rpaLe, 6);
    assert(tbl.rewriteEnhancedConnComplete(connEvt, sizeof(connEvt)));
    assert(connEvt[7] == 0x02);
    assert(memcmp(connEvt + 8, idAddr, 6) == 0);
    assert(memcmp(connEvt + 20, rpaLe, 6) == 0);

    std::puts("PASS: btleadv_swirk");
    return 0;
}
