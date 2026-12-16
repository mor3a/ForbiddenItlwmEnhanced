#import <Foundation/Foundation.h>
#import <CoreAudio/CoreAudio.h>
API_AVAILABLE(macos(14.2))
@interface Spatial : NSObject
- (OSStatus)start:(NSString * _Nonnull)uid;
- (void)stop;
@property(nonatomic, readonly) OSStatus failure;
@end
