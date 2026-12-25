// Drives the CryptoTokenKit classes with a fake TKSmartCard backed by the simulated CIE.
#import "../token/CIEToken.h"
#include "../core/Ops.h"
#include "SimCard.h"
namespace cie { Bytes gTestCaPrivExp; }
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
static NSData *D(const cie::Bytes &b) { return [NSData dataWithBytes:b.data() length:b.size()]; }
@interface FakeATR : NSObject @property NSData *bytes; @end
@implementation FakeATR @end
@interface FakeSlot : NSObject @property FakeATR *ATR; @property NSString *name; @property id card; - (id)makeSmartCard; @end
@implementation FakeSlot
- (id)makeSmartCard { return self.card; }   // private call made by TKSmartCardToken
@end
@interface FakeCard : NSObject @property FakeSlot *slot; @property BOOL sensitive, valid; @property id context; @property int open, sent; @property sim::SimCard *sim; @end
@implementation FakeCard
- (void)beginSessionWithReply:(void (^)(BOOL, NSError *))r { self.open++; dispatch_async(dispatch_get_global_queue(0, 0), ^{ r(YES, nil); }); }
- (void)endSession { self.open--; if (self.sensitive && self.sim) self.sim->reset(); }
- (void)transmitRequest:(NSData *)d reply:(void (^)(NSData *, NSError *))r {
    CHECK(self.open > 0); self.sent++; auto p = (const uint8_t *)d.bytes; auto o = self.sim->transmit(sim::Bytes(p, p + d.length));
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ r(D(o), nil); });
}
@end
@interface FakeAlg : NSObject @property NSString *base; @property NSArray *chain; @end
@implementation FakeAlg
- (BOOL)isAlgorithm:(SecKeyAlgorithm)a { return [self.base isEqual:(__bridge NSString *)a]; }
- (BOOL)supportsAlgorithm:(SecKeyAlgorithm)a { return [self.chain containsObject:(__bridge NSString *)a]; }
@end
static FakeCard *make(sim::SimCard *s, const cie::Bytes &atr) { FakeCard *c = [FakeCard new]; c.slot = [FakeSlot new]; c.slot.ATR = [FakeATR new]; c.slot.ATR.bytes = D(atr); c.sim = s; c.slot.card = c; c.valid = YES; return c; }
int main() { @autoreleasepool {
    char dir[] = "/tmp/cietokXXXXXX"; CHECK(mkdtemp(dir)); cie::setStoreDirForTests(dir);
    CIETokenDriver *drv = [CIETokenDriver new]; CHECK(drv);
    for (int v = 0; v < 4; v++) {
        sim::SimCard s({(v & 1) == 0, (v & 2) != 0, false}); cie::gTestCaPrivExp = s.caPrivExp(); NSError *e = nil;
        FakeCard *y = make(&s, {0x3b,0xfd,0x13,0x00,0x00,0x81,0x31,0xfe,0x15,0x80,0x73,0xc0,0x21,0xc0,0x57,0x59,0x75,0x62,0x69,0x4b,0x65,0x79,0x40});
        CHECK(![drv tokenDriver:drv createTokenForSmartCard:(id)y AID:nil error:&e] && e.code == TKErrorCodeTokenNotFound && y.sent == 0);
        FakeCard *c = make(&s, s.atr()); e = nil;
        CHECK(![drv tokenDriver:drv createTokenForSmartCard:(id)c AID:nil error:&e] && e.code == TKErrorCodeTokenNotFound && c.open == 0);
        cie::pairCard([&](const cie::Bytes &a) { return s.transmit(a); }, s.atr(), "12345678"); s.reset();
        e = nil; TKSmartCardToken *t = [drv tokenDriver:drv createTokenForSmartCard:(id)c AID:nil error:&e];
        if (!t) { printf("FAIL token: %s\n", e.description.UTF8String); exit(1); }
        CHECK(t.keychainContents.items.count == 2); printf("instance %s\n", t.configuration.instanceID.UTF8String);
        TKTokenKeychainKey *k = [t.keychainContents keyForObjectID:@"cie-key" error:nil]; CHECK(k.canSign && k.keySizeInBits == 2048);
        gTestCardForSession = ^(TKSmartCardTokenSession *) { return (TKSmartCard *)c; };
        id<TKTokenSessionDelegate> ss = (id)[(id<TKTokenDelegate>)t token:t createSessionWithError:&e]; CHECK(ss);
        FakeAlg *ok = [FakeAlg new]; ok.base = (id)kSecKeyAlgorithmRSASignatureRaw; ok.chain = @[ (id)kSecKeyAlgorithmRSASignatureDigestPKCS1v15Raw ];
        FakeAlg *pss = [FakeAlg new]; pss.base = ok.base; pss.chain = @[ (id)kSecKeyAlgorithmRSASignatureDigestPSSSHA256 ];
        CHECK([ss tokenSession:(id)ss supportsOperation:TKTokenOperationSignData usingKey:@"cie-key" algorithm:(id)ok]);
        CHECK(![ss tokenSession:(id)ss supportsOperation:TKTokenOperationSignData usingKey:@"cie-key" algorithm:(id)pss]);
        CHECK(![ss tokenSession:(id)ss supportsOperation:TKTokenOperationDecryptData usingKey:@"cie-key" algorithm:(id)ok]);
        cie::Bytes di = cie::randomBytes(51), blk(256, 0xff); blk[0] = 0; blk[1] = 1; blk[204] = 0; std::copy(di.begin(), di.end(), blk.begin() + 205);
        auto sign = [&](NSData *d) { e = nil; return [ss tokenSession:(id)ss signData:d usingKey:@"cie-key" algorithm:(id)ok error:&e]; };
        CHECK(!sign(D(blk)) && e.code == TKErrorCodeAuthenticationNeeded);
        auto auth = [&](NSString *pin) { e = nil; TKTokenSmartCardPINAuthOperation *a = (id)[ss tokenSession:(id)ss beginAuthForOperation:TKTokenOperationSignData constraint:@"PIN" error:&e]; a.PIN = pin; return [a finishWithError:&e]; };
        int vc = s.verifyCount; CHECK(!auth(@"abcd") && s.verifyCount == vc); CHECK(!auth(nil) && s.verifyCount == vc);
        CHECK(!auth(@"0000") && e.code == TKErrorCodeAuthenticationFailed && s.verifyCount == vc + 1); CHECK(!sign(D(blk)) && s.verifyCount == vc + 1);
        vc = s.verifyCount; CHECK(auth(@"5678")); int sent = c.sent; for (int i = 0; i < 3; i++) { NSData *g = sign(D(blk)); CHECK(g); auto p = (const uint8_t *)g.bytes; CHECK(s.verifySignature(sim::Bytes(p, p + g.length), di)); }
        CHECK(s.verifyCount == vc + 1 && c.sent - sent < 20 && c.open == 1);   // one VERIFY, no new channel, card held
        s.reset(); s.pin = "00001111"; vc = s.verifyCount; CHECK(!sign(D(blk))); CHECK(!sign(D(blk)) && e.code == TKErrorCodeAuthenticationNeeded && s.verifyCount == vc + 1);
        CHECK(c.open == 0); cie::forget("123456789012"); printf("variant %d ok\n", v);
    }
    rmdir(dir); puts("ALL OK");
} }
