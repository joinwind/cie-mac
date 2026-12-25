#include "Pcsc.h"
#include <PCSC/winscard.h>
#include <PCSC/wintypes.h>
#include <cstdio>
#include <unistd.h>

namespace cie {
namespace {
std::string hex(int32_t v) { char b[16]; snprintf(b, sizeof b, "%08X", (uint32_t)v); return b; }

[[noreturn]] void fail(const char *what, int32_t rc) {
    uint32_t u = (uint32_t)rc;
    if (u == (uint32_t)SCARD_W_REMOVED_CARD || u == (uint32_t)SCARD_E_NO_SMARTCARD)
        throw Error(Err::Comm, "La carta è stata spostata o tolta dal lettore");
    if (u == (uint32_t)SCARD_E_SHARING_VIOLATION)
        throw Error(Err::Comm, "Il lettore è occupato da un'altra applicazione");
    throw Error(Err::Comm, std::string("Errore del lettore (") + what + " " + hex(rc) + ")");
}

struct Context {
    SCARDCONTEXT h = 0;
    int32_t rc;
    Context() { rc = SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, &h); }
    ~Context() { if (rc == SCARD_S_SUCCESS) SCardReleaseContext(h); }
};
bool isRc(int32_t rc, uint32_t code) { return (uint32_t)rc == code; }
} // namespace

std::vector<ReaderInfo> listReaders() {
    Context c;
    if (c.rc != SCARD_S_SUCCESS) {
        // macOS stops the service when no reader is attached
        if (isRc(c.rc, (uint32_t)SCARD_E_NO_SERVICE)) return {};
        fail("servizio smart card", c.rc);
    }
    uint32_t len = 0;
    int32_t rc = SCardListReaders(c.h, nullptr, nullptr, &len);
    if (isRc(rc, (uint32_t)SCARD_E_NO_READERS_AVAILABLE) || (rc == SCARD_S_SUCCESS && len < 2)) return {};
    if (rc != SCARD_S_SUCCESS) fail("elenco lettori", rc);
    std::vector<char> names(len + 2, 0);
    rc = SCardListReaders(c.h, nullptr, names.data(), &len);
    if (isRc(rc, (uint32_t)SCARD_E_NO_READERS_AVAILABLE)) return {};
    if (rc != SCARD_S_SUCCESS) fail("elenco lettori", rc);

    std::vector<ReaderInfo> out;
    for (const char *p = names.data(); *p; p += std::string(p).size() + 1) {
        ReaderInfo r; r.name = p;
        SCARD_READERSTATE_A st = {};
        st.szReader = r.name.c_str();
        st.dwCurrentState = SCARD_STATE_UNAWARE;
        if (SCardGetStatusChange(c.h, 0, &st, 1) == SCARD_S_SUCCESS && (st.dwEventState & SCARD_STATE_PRESENT)) {
            r.cardPresent = true;
            uint32_t n = st.cbAtr <= sizeof st.rgbAtr ? (uint32_t)st.cbAtr : 0;
            r.atr.assign(st.rgbAtr, st.rgbAtr + n);
            r.type = cardTypeFromATR(r.atr);
        }
        out.push_back(r);
    }
    return out;
}

ReaderInfo findCie() {
    auto all = listReaders();
    if (all.empty()) throw Error(Err::NotCie, "Nessun lettore collegato");
    for (auto &r : all) if (r.type != CardType::Unknown) return r;
    throw Error(Err::NotCie, "Appoggia la CIE sul lettore");
}

struct Connection::Impl {
    Context ctx;
    SCARDHANDLE card = 0;
    uint32_t proto = 0;
    Bytes atr;
};

Connection::Connection(const ReaderInfo &r) : p_(new Impl) {
    if (p_->ctx.rc != SCARD_S_SUCCESS) fail("servizio smart card", p_->ctx.rc);
    int32_t rc = 0;
    for (int i = 0; i < 25; i++) {   // the system token service may hold the card for a moment
        rc = SCardConnect(p_->ctx.h, r.name.c_str(), SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                          &p_->card, &p_->proto);
        if (!isRc(rc, (uint32_t)SCARD_E_SHARING_VIOLATION)) break;
        usleep(200000);
    }
    if (rc != SCARD_S_SUCCESS) fail("connessione", rc);
    rc = SCardBeginTransaction(p_->card);
    if (isRc(rc, (uint32_t)SCARD_W_RESET_CARD)) {
        rc = SCardReconnect(p_->card, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, SCARD_LEAVE_CARD, &p_->proto);
        if (rc == SCARD_S_SUCCESS) rc = SCardBeginTransaction(p_->card);
    }
    // The card may have been swapped since listReaders(): trust only what is there now.
    if (rc == SCARD_S_SUCCESS) {
        unsigned char atr[64]; uint32_t n = sizeof atr, nameLen = 0, state = 0, proto = 0;
        rc = SCardStatus(p_->card, nullptr, &nameLen, &state, &proto, atr, &n);
        if (rc == SCARD_S_SUCCESS) p_->atr.assign(atr, atr + n);
    }
    if (rc != SCARD_S_SUCCESS || cardTypeFromATR(p_->atr) == CardType::Unknown) {
        SCardDisconnect(p_->card, SCARD_LEAVE_CARD);
        if (rc != SCARD_S_SUCCESS) fail("transazione", rc);
        throw Error(Err::NotCie, "La carta sul lettore non è una CIE");
    }
}

Connection::~Connection() {
    SCardEndTransaction(p_->card, SCARD_RESET_CARD);
    SCardDisconnect(p_->card, SCARD_RESET_CARD);
}

const Bytes &Connection::atr() const { return p_->atr; }

Transport Connection::transport() {
    Impl *p = p_.get();
    return [p](const Bytes &apdu) {
        unsigned char out[4096]; uint32_t n = sizeof out;
        SCARD_IO_REQUEST io = {p->proto, sizeof(SCARD_IO_REQUEST)};
        int32_t rc = SCardTransmit(p->card, &io, apdu.data(), (uint32_t)apdu.size(), nullptr, out, &n);
        if (rc != SCARD_S_SUCCESS) fail("comando", rc);
        return Bytes(out, out + n);
    };
}
} // namespace cie
