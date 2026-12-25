// CIE 3.0 (IAS-ECC) card protocol.
// Derived from italia/cie-middleware-macos (BSD-3, see LICENSE-originale.txt).
#pragma once
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace cie {

using Bytes = std::vector<uint8_t>;

enum class Err {
    Comm,          // reader / transport failure, card removed
    NotCie,        // no supported CIE
    CardStatus,    // unexpected status word
    Crypto,        // secure messaging or authentication mismatch
    WrongPin,      // attempts() tells how many tries are left (-1 = unknown)
    PinLocked,
    NotPaired,
    AlreadyPaired,
    Storage,
    BadArgument,
};

class Error : public std::runtime_error {
public:
    Error(Err c, const std::string &m, int attempts = -1, uint16_t sw = 0)
        : std::runtime_error(m), code(c), attemptsLeft(attempts), statusWord(sw) {}
    Err code;
    int attemptsLeft;
    uint16_t statusWord;
};

enum class CardType { Unknown, Gemalto, STM, NXP, Actalis, Bit4id };
CardType cardTypeFromATR(const Bytes &atr);
const char *cardTypeName(CardType t);

// Sends one raw APDU, returns the raw response (data + SW1 SW2). Throws Error(Comm).
using Transport = std::function<Bytes(const Bytes &apdu)>;

class Card {
public:
    Card(Transport t, const Bytes &atr);
    ~Card();
    Card(const Card &) = delete;
    Card &operator=(const Card &) = delete;

    CardType type() const { return type_; }

    // Plain phase, no PIN: identifies the card and derives its cache key.
    void open();
    const std::string &id() const { return id_; }   // 12 digits, "IdServizi"
    // Encrypts/decrypts with a key only this physical card can reproduce.
    Bytes seal(const Bytes &clear) const;
    Bytes unseal(const Bytes &sealed) const;

    // DH + mutual authentication. Must follow open().
    void startSecureChannel();

    // One VERIFY exactly. Never retried: three wrong PINs lock the card.
    void verifyPin(const std::string &pin8);
    void verifyPuk(const std::string &puk8);
    void changePin(const std::string &oldPin8, const std::string &newPin8);
    void setPinAfterPuk(const std::string &newPin8);

    Bytes readCertificate();              // DER, needs verifyPin()
    // Card applies PKCS#1 v1.5 padding. With the public key, the result is checked and retried.
    Bytes sign(const Bytes &digestInfo, const Bytes &modulus = {}, const Bytes &exponent = {});

private:
    struct Resp { Bytes data; uint16_t sw; };
    Transport tx_;
    CardType type_;
    std::string id_;
    Bytes cacheKey_, cacheIv_;
    Bytes dappMod_, dappExp_;
    Bytes g_, p_, q_;
    Bytes caMod_, caExp_, caCar_, caAid_;
    Bytes dhPub_, iccPub_;
    Bytes kEnc_, kMac_, ssc_;

    Resp raw(const Bytes &apdu);
    Resp plain(const Bytes &head, const Bytes &data, int le = -1, bool fixedAnswer = true);
    Resp plainOnce(const Bytes &head, const Bytes &data, int le);
    Resp secure(const Bytes &head, const Bytes &data, int le = -1);
    Bytes wrap(const Bytes &head, const Bytes &data, int le);
    bool tryUnwrap(const Bytes &resp, Resp &out) const;
    bool repair(Bytes resp, Resp &out) const;
    std::string describeFailure(const Bytes &head, const Resp &r, const Bytes &ssc) const;
    Bytes readFile(uint16_t fid, bool sm);
    void bumpSsc();
    void check(const Resp &r, const char *what) const;
    void checkPin(const Resp &r, const char *what) const;
    void selectIas();
    void selectCie();
    void readDhParams();
    void readExtAuthKey();
    void dhKeyExchange();
    void mutualAuth();
    bool chipAuth(const Bytes &challengeTail, bool last);
};

// Exposed for the PKCS#11 / token layers and for tests.
Bytes sha256(const Bytes &d);
Bytes sha512(const Bytes &d);
Bytes modExp(const Bytes &base, const Bytes &exp, const Bytes &mod); // left padded to |mod|
Bytes randomBytes(size_t n);
Bytes des3Cbc(const Bytes &key16, const Bytes &data, bool encrypt);
Bytes retailMac(const Bytes &key16, const Bytes &paddedData);
Bytes tlv(uint32_t tag, const Bytes &value);
Bytes isoPad(Bytes d, size_t block);
Bytes isoUnpad(Bytes d);
void wipe(Bytes &b);
void wipe(std::string &s);
bool isDigits(const std::string &s, size_t len);

struct Tlv { uint32_t tag; Bytes value; };
std::vector<Tlv> parseTlv(const Bytes &d, bool lenient = true);

} // namespace cie
