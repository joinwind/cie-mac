#import "CIEToken.h"
#import <os/log.h>
#include <memory>
#include "../core/Ops.h"

using cie::Bytes;
static const NSTimeInterval kPinLifetime = 120;   // seconds a verified PIN is kept in this process
static const int64_t kHold = 20 * NSEC_PER_SEC;     // idle time before the card is released
#ifdef CIE_TESTING
TKSmartCard *(^gTestCardForSession)(TKSmartCardTokenSession *) = nil;
#endif

static NSData *toData(const Bytes &b) { return [NSData dataWithBytes:b.data() length:b.size()]; }
static Bytes toBytes(NSData *d) { auto p = (const uint8_t *)d.bytes; return Bytes(p, p + d.length); }

static NSError *toError(const cie::Error &e) {
    TKErrorCode code;
    switch (e.code) {
    case cie::Err::WrongPin: code = TKErrorCodeAuthenticationFailed; break;
    case cie::Err::BadArgument: code = TKErrorCodeBadParameter; break;
    case cie::Err::NotCie: case cie::Err::NotPaired: code = TKErrorCodeTokenNotFound; break;
    default: code = TKErrorCodeCommunicationError;
    }
    os_log_error(OS_LOG_DEFAULT, "CIE Mac: %{public}s", e.what());
    return [NSError errorWithDomain:TKErrorDomain code:code userInfo:@{NSLocalizedDescriptionKey : @(e.what())}];
}

static cie::Transport transportFor(TKSmartCard *card) {
    return [card](const Bytes &apdu) {
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSData *resp = nil;
        [card transmitRequest:toData(apdu) reply:^(NSData *r, NSError *) { resp = r; dispatch_semaphore_signal(sem); }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        if (!resp) throw cie::Error(cie::Err::Comm, "La carta non risponde");
        return toBytes(resp);
    };
}
static BOOL begin(TKSmartCard *card, NSError **error) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO; __block NSError *err = nil;
    [card beginSessionWithReply:^(BOOL s, NSError *e) { ok = s; err = e; dispatch_semaphore_signal(sem); }];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    if (!ok && error) *error = err ?: [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeCommunicationError userInfo:nil];
    return ok;
}

// Runs work(transport, atr) in an exclusive session.
static BOOL withCard(TKSmartCard *card, NSError **error, const std::function<void(cie::Transport, const Bytes &)> &work) {
    if (!card) {
        if (error && !*error) *error = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeCommunicationError userInfo:nil];
        return NO;
    }
    if (!begin(card, error)) return NO;
    BOOL ok = YES;
    try { work(transportFor(card), toBytes(card.slot.ATR.bytes)); }
    catch (cie::Error &e) { ok = NO; if (error) *error = toError(e); }
    catch (...) { ok = NO; if (error) *error = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeCommunicationError userInfo:nil]; }
    [card endSession];
    return ok;
}

// Shared by all sessions of the token, so that Chrome's parallel handshakes reuse one channel.
@interface CIEToken : TKSmartCardToken <TKTokenDelegate>
- (void)prepareWithCard:(TKSmartCard *)card;
- (BOOL)verifyPin:(const std::string &)pin card:(TKSmartCard *)card error:(NSError **)error;
- (NSData *)sign:(NSData *)block pin:(const std::string &)pin card:(TKSmartCard *)card error:(NSError **)error;
@end

@interface CIETokenSession : TKSmartCardTokenSession <TKTokenSessionDelegate>
- (TKSmartCard *)cardWithError:(NSError **)error;
- (void)keepPin:(NSString *)pin;
@end

@interface CIEAuthOperation : TKTokenSmartCardPINAuthOperation
@property (weak) CIETokenSession *cieSession;
@end

@implementation CIEAuthOperation
- (BOOL)finishWithError:(NSError **)error {
    CIETokenSession *s = self.cieSession;
    NSString *pin = self.PIN;
    self.PIN = nil;
    NSError *e = nil;
    std::string p = pin.UTF8String ?: "";
    if (!cie::isDigits(p, 4) && !cie::isDigits(p, 8)) {   // not a possible PIN: the card is not asked
        cie::wipe(p);
        if (error) *error = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeAuthenticationFailed userInfo:nil];
        return NO;
    }
    TKSmartCard *card = [s cardWithError:&e];
    BOOL ok = card && [(CIEToken *)s.token verifyPin:p card:card error:&e];
    cie::wipe(p);
    if (ok) [s keepPin:pin];
    else if (error) *error = e;
    return ok;
}
@end

@implementation CIETokenSession {
    NSString *_pin;
    NSDate *_pinDate;
}
- (instancetype)initWithToken:(TKToken *)token {
    if ((self = [super initWithToken:token])) self.delegate = self;
    return self;
}
- (TKSmartCard *)cardWithError:(NSError **)error {
#ifdef CIE_TESTING
    if (gTestCardForSession) return gTestCardForSession(self);
#endif
    return [self getSmartCardWithError:error];
}
- (void)keepPin:(NSString *)pin {
    @synchronized(self) { _pin = [pin copy]; _pinDate = [NSDate date]; }
}
- (NSString *)takePin {
    @synchronized(self) {
        if (_pin && -_pinDate.timeIntervalSinceNow > kPinLifetime) _pin = nil;
        return _pin;
    }
}
- (TKTokenAuthOperation *)tokenSession:(TKTokenSession *)session beginAuthForOperation:(TKTokenOperation)op
                            constraint:(TKTokenOperationConstraint)constraint error:(NSError **)error {
    CIEAuthOperation *a = [CIEAuthOperation new];
    a.cieSession = self;
    TKSmartCardPINFormat *f = [TKSmartCardPINFormat new];
    f.charset = TKSmartCardPINCharsetNumeric;
    f.minPINLength = 4;
    f.maxPINLength = 8;
    a.PINFormat = f;
    // Build the channel while the user types: no PIN is needed for that.
    if (TKSmartCard *card = [self cardWithError:nil]) [(CIEToken *)self.token prepareWithCard:card];
    return a;
}
- (BOOL)tokenSession:(TKTokenSession *)session supportsOperation:(TKTokenOperation)op usingKey:(TKTokenObjectID)key
           algorithm:(TKTokenKeyAlgorithm *)alg {
    // The card adds PKCS#1 v1.5 padding by itself: PSS and decryption are impossible.
    return op == TKTokenOperationSignData && [self.token.keychainContents keyForObjectID:key error:nil] != nil &&
           [alg isAlgorithm:kSecKeyAlgorithmRSASignatureRaw] && [alg supportsAlgorithm:kSecKeyAlgorithmRSASignatureDigestPKCS1v15Raw];
}
- (NSData *)tokenSession:(TKTokenSession *)session signData:(NSData *)data usingKey:(TKTokenObjectID)key
               algorithm:(TKTokenKeyAlgorithm *)alg error:(NSError **)error {
    NSString *pin = [self takePin];
    if (!pin) {
        if (error) *error = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeAuthenticationNeeded userInfo:nil];
        return nil;
    }
    NSError *e = nil;
    std::string p = pin.UTF8String;
    TKSmartCard *card = [self cardWithError:&e];
    NSData *sig = card ? [(CIEToken *)self.token sign:data pin:p card:card error:&e] : nil;
    cie::wipe(p);
    if (!sig) {
        @synchronized(self) { _pin = nil; }   // never send a doubtful PIN twice
        if (error) *error = e;
        return nil;
    }
    return sig;
}
@end

@implementation CIEToken {
    dispatch_queue_t _queue;               // everything below is touched only here
    std::unique_ptr<cie::LiveCard> _live;
    TKSmartCard *_card;                    // session held open while _live exists
    NSUInteger _use;
}
- (instancetype)initWithSmartCard:(TKSmartCard *)card AID:(NSData *)AID instanceID:(NSString *)i tokenDriver:(TKSmartCardTokenDriver *)d {
    if ((self = [super initWithSmartCard:card AID:AID instanceID:i tokenDriver:d])) _queue = dispatch_queue_create("cie.card", DISPATCH_QUEUE_SERIAL);
    return self;
}
- (void)dealloc { if (_live) { _live.reset(); [_card endSession]; } }
- (TKTokenSession *)token:(TKToken *)token createSessionWithError:(NSError **)error {
    return [[CIETokenSession alloc] initWithToken:self];
}
// The held session is sensitive: the card is reset, dropping the PIN, as soon as it ends.
- (void)drop {
    if (!_live) return;
    _live.reset();
    [_card endSession];
    _card = nil;
}
- (void)keepForAWhile {
    NSUInteger use = ++_use;
    __weak CIEToken *weak = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, kHold), _queue, ^{
        CIEToken *t = weak;
        if (t && t->_use == use) [t drop];
    });
}
- (BOOL)with:(TKSmartCard *)card error:(NSError **)error run:(const std::function<void(cie::LiveCard &)> &)work {
    __block BOOL ok = NO;
    __block NSError *err = nil;
    const auto *w = &work;
    dispatch_sync(_queue, ^{
        if (self->_live && !self->_card.valid) [self drop];
        if (!self->_live) {
            card.sensitive = YES;
            NSError *e = nil;
            if (!begin(card, &e)) { err = e; return; }
            self->_card = card;
            try { self->_live.reset(new cie::LiveCard(transportFor(card), toBytes(card.slot.ATR.bytes), self.configuration.instanceID.UTF8String ?: "")); }
            catch (cie::Error &x) { err = toError(x); [card endSession]; self->_card = nil; return; }
        }
        try { (*w)(*self->_live); ok = YES; }
        catch (cie::Error &x) { err = toError(x); }
        catch (...) { err = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeCommunicationError userInfo:nil]; }
        if (ok) [self keepForAWhile]; else [self drop];
    });
    if (!ok && error) *error = err;
    return ok;
}
- (void)prepareWithCard:(TKSmartCard *)card {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if ([self with:card error:nil run:[](cie::LiveCard &c) { c.prepare(); }]) os_log(OS_LOG_DEFAULT, "CIE Mac: canale pronto");
    });
}
- (BOOL)verifyPin:(const std::string &)pin card:(TKSmartCard *)card error:(NSError **)error {
    BOOL ok = [self with:card error:error run:[&](cie::LiveCard &c) { if (!c.verifiedWith(pin)) c.verify(pin); }];
    if (ok) os_log(OS_LOG_DEFAULT, "CIE Mac: PIN accettato");
    return ok;
}
- (NSData *)sign:(NSData *)block pin:(const std::string &)pin card:(TKSmartCard *)card error:(NSError **)error {
    Bytes sig;
    BOOL ok = [self with:card error:error run:[&](cie::LiveCard &c) {
        Bytes di = cie::stripPkcs1Padding(toBytes(block));
        if (!c.verifiedWith(pin)) c.verify(pin);
        sig = c.sign(di);
    }];
    if (ok) os_log(OS_LOG_DEFAULT, "CIE Mac: firma eseguita");
    return ok ? toData(sig) : nil;
}
@end

@implementation CIETokenDriver
- (instancetype)init {
    if ((self = [super init])) self.delegate = self;
    return self;
}
- (TKSmartCardToken *)tokenDriver:(TKSmartCardTokenDriver *)driver createTokenForSmartCard:(TKSmartCard *)card
                              AID:(NSData *)AID error:(NSError **)error {
    // Look at the ATR first: other smart cards (YubiKey, bank cards) must not receive any command.
    if (cie::cardTypeFromATR(toBytes(card.slot.ATR.bytes)) == cie::CardType::Unknown) {
        if (error) *error = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeTokenNotFound userInfo:nil];
        return nil;
    }
    os_log(OS_LOG_DEFAULT, "CIE Mac: carta nel lettore");
    cie::Pairing pairing;
    cie::Pairing *out = &pairing;
    if (!withCard(card, error, [&](cie::Transport tx, const Bytes &atr) { *out = cie::loadPairing(tx, atr); })) return nil;
    cie::wipe(pairing.pinPrefix);

    id cert = CFBridgingRelease(SecCertificateCreateWithData(nullptr, (__bridge CFDataRef)toData(pairing.cert)));
    CIEToken *token = cert ? [[CIEToken alloc] initWithSmartCard:card AID:AID instanceID:@(pairing.id.c_str()) tokenDriver:driver] : nil;
    if (!token) {
        if (error) *error = [NSError errorWithDomain:TKErrorDomain code:TKErrorCodeCorruptedData userInfo:nil];
        return nil;
    }
    token.delegate = token;
    NSString *label = [@"CIE " stringByAppendingString:@(pairing.name.c_str()) ?: @""];
    TKTokenKeychainCertificate *c = [[TKTokenKeychainCertificate alloc] initWithCertificate:(__bridge SecCertificateRef)cert objectID:@"cie-cert"];
    TKTokenKeychainKey *k = [[TKTokenKeychainKey alloc] initWithCertificate:(__bridge SecCertificateRef)cert objectID:@"cie-key"];
    c.label = label;
    k.label = label;
    k.canSign = YES;
    k.canDecrypt = NO;
    k.canPerformKeyExchange = NO;
    k.suitableForLogin = NO;
    k.constraints = @{@(TKTokenOperationSignData) : @"PIN"};
    [token.keychainContents fillWithItems:@[ c, k ]];
    os_log(OS_LOG_DEFAULT, "CIE Mac: certificato disponibile");
    return token;
}
@end
