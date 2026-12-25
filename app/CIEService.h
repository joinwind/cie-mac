#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
@interface CIEReader : NSObject
@property (readonly) NSString *name;
@property (readonly) BOOL cardPresent;
@property (readonly) BOOL isCie;
@property (readonly) NSString *chip;
@end
@interface CIEPaired : NSObject
@property (readonly) NSString *cardID;
@property (readonly) NSString *name;
@end
@interface CIECardInfo : NSObject
@property (readonly, nullable) NSString *name;      // nil = CIE on the reader but not paired
@property (readonly, nullable) NSString *expiry;
@property (readonly) BOOL expired;
@end
// Blocking calls: use off the main thread. Errors carry an Italian description.
@interface CIEService : NSObject
+ (nullable NSArray<CIEReader *> *)readersWithError:(NSError **)error;       // sends nothing to the cards
+ (NSArray<CIEPaired *> *)pairedCards;
+ (nullable CIECardInfo *)currentCardWithError:(NSError **)error;
+ (BOOL)pairWithPin:(NSString *)pin progress:(void (^)(NSString *))progress error:(NSError **)error;
+ (BOOL)testPin:(NSString *)pin error:(NSError **)error;                     // verifies PIN and one signature
+ (BOOL)changePin:(NSString *)oldPin to:(NSString *)newPin error:(NSError **)error;
+ (BOOL)unblockWithPuk:(NSString *)puk newPin:(NSString *)newPin error:(NSError **)error;
+ (BOOL)forget:(NSString *)cardID error:(NSError **)error;
+ (nullable NSString *)weaknessOfPin:(NSString *)pin;
@end
NS_ASSUME_NONNULL_END
