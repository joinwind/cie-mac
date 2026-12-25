#import "CIEService.h"
#include "../core/Ops.h"
#include "../core/Pcsc.h"
#include <mutex>

using cie::Bytes;
static NSString *S(const std::string &s) { return [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSUTF8StringEncoding] ?: @""; }

@interface CIEReader () { @public std::string n; BOOL present, cie_; std::string t; } @end
@implementation CIEReader
- (NSString *)name { return S(n); }
- (BOOL)cardPresent { return present; }
- (BOOL)isCie { return cie_; }
- (NSString *)chip { return S(t); }
@end
@interface CIEPaired () { @public std::string i, n; } @end
@implementation CIEPaired
- (NSString *)cardID { return S(i); }
- (NSString *)name { return S(n); }
@end
@interface CIECardInfo () { @public std::string n, e; BOOL paired, exp; } @end
@implementation CIECardInfo
- (NSString *)name { return paired ? S(n) : nil; }
- (NSString *)expiry { return paired ? S(e) : nil; }
- (BOOL)expired { return exp; }
@end

static BOOL run(NSError **error, const std::function<void()> &f) {
    static std::mutex lock;                 // one card operation at a time
    std::lock_guard<std::mutex> l(lock);
    std::string msg; NSInteger code = -1;
    try { f(); return YES; }
    catch (cie::Error &e) {
        msg = e.what(); code = (NSInteger)e.code;
        if (e.code == cie::Err::WrongPin && e.attemptsLeft >= 0)
            msg += e.attemptsLeft == 0 ? ". La carta ora è bloccata." : e.attemptsLeft == 1 ? ". Resta 1 solo tentativo." : ". Tentativi rimasti: " + std::to_string(e.attemptsLeft) + ".";
        if (e.code == cie::Err::PinLocked) msg += ". Se è il PIN, puoi sbloccarlo con il PUK.";
    } catch (std::exception &e) { msg = e.what(); }
    if (error) *error = [NSError errorWithDomain:@"CIE" code:code userInfo:@{NSLocalizedDescriptionKey : S(msg)}];
    return NO;
}
static std::string C(NSString *s) { return s.UTF8String ?: ""; }

@implementation CIEService
+ (NSArray<CIEReader *> *)readersWithError:(NSError **)error {
    NSMutableArray *a = [NSMutableArray array];
    BOOL ok = run(error, [&] {
        for (auto &r : cie::listReaders()) {
            CIEReader *o = [CIEReader new];
            o->n = r.name; o->present = r.cardPresent; o->cie_ = r.type != cie::CardType::Unknown; o->t = cie::cardTypeName(r.type);
            [a addObject:o];
        }
    });
    return ok ? a : nil;
}
+ (NSArray<CIEPaired *> *)pairedCards {
    NSMutableArray *a = [NSMutableArray array];
    run(nil, [&] { for (auto &p : cie::pairedCards()) { CIEPaired *o = [CIEPaired new]; o->i = p.id; o->n = p.name; [a addObject:o]; } });
    return a;
}
+ (CIECardInfo *)currentCardWithError:(NSError **)error {
    CIECardInfo *o = [CIECardInfo new];
    BOOL ok = run(error, [&] {
        cie::Connection c(cie::findCie());
        try {
            auto p = cie::loadPairing(c.transport(), c.atr()); cie::wipe(p.pinPrefix);
            auto i = cie::certInfo(p.cert);
            o->paired = YES; o->n = p.name; o->e = i.notAfter; o->exp = i.expired;
        } catch (cie::Error &e) { if (e.code != cie::Err::NotPaired) throw; }
    });
    return ok ? o : nil;
}
+ (BOOL)pairWithPin:(NSString *)pin progress:(void (^)(NSString *))progress error:(NSError **)error {
    return run(error, [&] {
        cie::Connection c(cie::findCie());
        cie::pairCard(c.transport(), c.atr(), C(pin), [&](const std::string &m) { progress(S(m)); });
    });
}
+ (BOOL)testPin:(NSString *)pin error:(NSError **)error {
    return run(error, [&] {
        cie::Connection c(cie::findCie());
        auto p = cie::loadPairing(c.transport(), c.atr()); cie::wipe(p.pinPrefix);
        // DigestInfo(SHA-256) of random data, checked against the certificate's public key
        static const uint8_t prefix[] = {0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20};
        Bytes di(prefix, prefix + sizeof prefix), h = cie::sha256(cie::randomBytes(32));
        di.insert(di.end(), h.begin(), h.end());
        Bytes sig = cie::signDigestInfo(c.transport(), c.atr(), p.id, C(pin), di);
        auto k = cie::certParts(p.cert);
        if (cie::stripPkcs1Padding(cie::modExp(sig, k.exponent, k.modulus)) != di)
            throw cie::Error(cie::Err::Crypto, "La firma della carta non corrisponde al certificato");
    });
}
+ (BOOL)changePin:(NSString *)o to:(NSString *)n error:(NSError **)error {
    return run(error, [&] { cie::Connection c(cie::findCie()); cie::changePin(c.transport(), c.atr(), C(o), C(n)); });
}
+ (BOOL)unblockWithPuk:(NSString *)puk newPin:(NSString *)n error:(NSError **)error {
    return run(error, [&] { cie::Connection c(cie::findCie()); cie::unblockPin(c.transport(), c.atr(), C(puk), C(n)); });
}
+ (BOOL)forget:(NSString *)cardID error:(NSError **)error { return run(error, [&] { cie::forget(C(cardID)); }); }
+ (NSString *)weaknessOfPin:(NSString *)pin { auto w = cie::pinWeakness(C(pin)); return w.empty() ? nil : S(w); }
@end
