// Replaces the PC/SC framework in tests: a YubiKey (must never be opened) and a CIE reader.
#include "fake_pcsc.h"
#include <PCSC/winscard.h>
#include <PCSC/wintypes.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
sim::SimCard *gFakeCard = nullptr; bool gFakeNoReaders = false; int gFakeOpen = 0, gFakeBusy = 0, gFakeTransmits = 0, gFakeFailAt = -1;
static const unsigned char kYubi[] = {0x3b,0xfd,0x13,0x00,0x00,0x81,0x31,0xfe,0x15,0x80,0x73,0xc0,0x21,0xc0,0x57,0x59,0x75,0x62,0x69,0x4b,0x65,0x79,0x40};
static const char kNames[] = "Yubico YubiKey FIDO+CCID\0GHI NC001\0";
extern "C" {
int32_t SCardEstablishContext(uint32_t, const void *, const void *, LPSCARDCONTEXT h) { *h = 1; return 0; }
int32_t SCardReleaseContext(SCARDCONTEXT) { return 0; }
int32_t SCardListReaders(SCARDCONTEXT, const char *, char *b, uint32_t *n) {
    if (gFakeNoReaders) return (int32_t)SCARD_E_NO_READERS_AVAILABLE;
    if (b) memcpy(b, kNames, sizeof kNames); *n = sizeof kNames; return 0;
}
int32_t SCardGetStatusChange(SCARDCONTEXT, uint32_t, LPSCARD_READERSTATE_A s, uint32_t) {
    bool y = strstr(s->szReader, "Yubi"); s->dwEventState = SCARD_STATE_CHANGED | SCARD_STATE_EMPTY;
    auto a = y ? sim::Bytes(kYubi, kYubi + sizeof kYubi) : gFakeCard ? gFakeCard->atr() : sim::Bytes();
    if (!a.empty()) { s->dwEventState = SCARD_STATE_CHANGED | SCARD_STATE_PRESENT; s->cbAtr = (uint32_t)a.size(); memcpy(s->rgbAtr, a.data(), a.size()); }
    return 0;
}
int32_t SCardConnect(SCARDCONTEXT, const char *n, uint32_t, uint32_t, LPSCARDHANDLE h, uint32_t *p) {
    if (strstr(n, "Yubi")) { puts("FAIL: YubiKey opened"); exit(1); }
    if (gFakeBusy > 0) { gFakeBusy--; return (int32_t)SCARD_E_SHARING_VIOLATION; }
    if (!gFakeCard) return (int32_t)SCARD_E_NO_SMARTCARD;
    gFakeOpen++; *h = 7; *p = 2; return 0;
}
int32_t SCardReconnect(SCARDHANDLE, uint32_t, uint32_t, uint32_t, uint32_t *) { return 0; }
int32_t SCardDisconnect(SCARDHANDLE, uint32_t d) { gFakeOpen--; if (d == SCARD_RESET_CARD && gFakeCard) gFakeCard->reset(); return 0; }
int32_t SCardBeginTransaction(SCARDHANDLE) { return 0; }
int32_t SCardEndTransaction(SCARDHANDLE, uint32_t) { return 0; }
int32_t SCardStatus(SCARDHANDLE, char *, uint32_t *, uint32_t *, uint32_t *, unsigned char *a, uint32_t *n) {
    auto v = gFakeCard->atr(); memcpy(a, v.data(), v.size()); *n = (uint32_t)v.size(); return 0;
}
int32_t SCardTransmit(SCARDHANDLE, LPCSCARD_IO_REQUEST, const unsigned char *b, uint32_t n, LPSCARD_IO_REQUEST, unsigned char *o, uint32_t *on) {
    gFakeTransmits++;
    if (gFakeFailAt >= 0 && gFakeFailAt-- == 0) return (int32_t)SCARD_W_REMOVED_CARD;
    if (!gFakeCard) return (int32_t)SCARD_W_REMOVED_CARD;
    auto r = gFakeCard->transmit({b, b + n}); if (r.size() > *on) return (int32_t)SCARD_E_INSUFFICIENT_BUFFER;
    memcpy(o, r.data(), r.size()); *on = (uint32_t)r.size(); return 0;
}
}
