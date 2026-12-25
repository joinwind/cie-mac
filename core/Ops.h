// Operations shared by the app, the PKCS#11 module and the system extension.
#pragma once
#include "CieCard.h"
namespace cie {

struct CertInfo { std::string givenName, surname, commonName, issuer, notAfter; bool expired = false; };
CertInfo certInfo(const Bytes &der);
struct CertParts { Bytes subject, issuer, serial, modulus, exponent; };
CertParts certParts(const Bytes &der);   // DER names/serial, unsigned big-endian key

struct PairedCard { std::string id, name; };
struct Pairing { std::string id, name, pinPrefix; Bytes cert; };

// ~/Library/Application Support/CIE Mac/Carte ; real home even inside the sandbox.
std::string storeDir();
void setStoreDirForTests(const std::string &dir);
std::vector<PairedCard> pairedCards();
bool isPaired(const std::string &id);
void forget(const std::string &id);

using Progress = std::function<void(const std::string &)>;

// All of these take a fresh connection and send at most one VERIFY.
Pairing pairCard(Transport tx, const Bytes &atr, const std::string &pin8, Progress p = nullptr);
Pairing loadPairing(Transport tx, const Bytes &atr);                    // no PIN; throws NotPaired
// expectedId guards against a card swapped after the user picked it: the PIN is not sent.
void checkPin(Transport tx, const Bytes &atr, const std::string &expectedId, const std::string &pin);
Bytes signDigestInfo(Transport tx, const Bytes &atr, const std::string &expectedId, const std::string &pin, const Bytes &digestInfo);

// A card kept ready between operations: building the secure channel takes the chip several
// seconds, and web servers give up if PIN check and each signature all start from scratch.
class LiveCard {
public:
    LiveCard(Transport tx, const Bytes &atr, const std::string &expectedId);
    ~LiveCard();
    void prepare();                       // secure channel only, no PIN involved
    void verify(const std::string &pin);  // 4 or 8 digits, one VERIFY
    bool verifiedWith(const std::string &pin) const { return !pin_.empty() && pin == entered_; }
    Bytes sign(const Bytes &digestInfo);  // after verify()
private:
    Card c_;
    std::string id_, pin_, entered_;      // accepted PIN, and the digits it was typed as
    Bytes mod_, exp_;                     // from the paired certificate, to check signatures
    bool ready_ = false, used_ = false;
};

void changePin(Transport tx, const Bytes &atr, const std::string &oldPin8, const std::string &newPin8);
void unblockPin(Transport tx, const Bytes &atr, const std::string &puk8, const std::string &newPin8);

// Empty if fine, otherwise the reason (Italian).
std::string pinWeakness(const std::string &pin8);
// 00 01 FF.. 00 DigestInfo -> DigestInfo. Throws BadArgument for anything else (e.g. PSS).
Bytes stripPkcs1Padding(const Bytes &block);
} // namespace cie
