#import <CoreAudio/AudioHardwareTapping.h>
#import <CoreAudio/CATapDescription.h>
#import "Spatial.h"
#import <AVFoundation/AVFoundation.h>
#import <stdatomic.h>

// The device callback only copies PCM. Never allocate or call AVFoundation here.
enum { capacity = 16384 };
typedef struct {
    float samples[capacity][2];
    atomic_uint write, read;
    atomic_int error;
} Ring;

static OSStatus capture(AudioDeviceID device, const AudioTimeStamp *now,
    const AudioBufferList *input, const AudioTimeStamp *inputTime,
    AudioBufferList *output, const AudioTimeStamp *outputTime, void *context) {
    Ring *r = context;
    if (!input->mNumberBuffers) return noErr;
    const AudioBuffer *a = input->mBuffers;
    if (!a->mData || !a->mDataByteSize) return noErr;
    bool split = input->mNumberBuffers == 2 && a->mNumberChannels == 1;
    if (split ? (!a[1].mData || a[1].mNumberChannels != 1 || a[1].mDataByteSize != a->mDataByteSize)
              : (input->mNumberBuffers != 1 || a->mNumberChannels != 2)) {
        atomic_store(&r->error, kAudioFormatUnsupportedDataFormatError);
        return noErr;
    }
    unsigned w = atomic_load(&r->write);
    unsigned n = a->mDataByteSize / (split ? 4 : 8);
    if (n > capacity - (w - atomic_load(&r->read))) return noErr;
    const float *left = a->mData, *right = split ? a[1].mData : left + 1;
    for (unsigned i = 0; i < n; i++) {
        unsigned pos = (w + i) % capacity;
        r->samples[pos][0] = left[i * (split ? 1 : 2)];
        r->samples[pos][1] = right[i * (split ? 1 : 2)];
    }
    atomic_store(&r->write, w + n);
    return noErr;
}

@implementation Spatial {
    Ring _ring;
    AudioObjectID _tap, _aggregate;
    AudioDeviceIOProcID _proc;
    AVSampleBufferAudioRenderer *_renderer;
    AVSampleBufferRenderSynchronizer *_sync;
    CMAudioFormatDescriptionRef _format;
    dispatch_source_t _timer;
    dispatch_queue_t _queue;
    int _rate;
    int64_t _frame;
    BOOL _playing;
    CFTimeInterval _lastData;
}
- (OSStatus)failure { return atomic_load(&_ring.error); }

- (OSStatus)start:(NSString *)uid {
    [self stop];
    atomic_store(&_ring.error, 0);
    atomic_store(&_ring.write, 0);
    atomic_store(&_ring.read, 0);
    OSStatus err = [self prepare:uid];
    if (err) [self stop];
    return err;
}
- (OSStatus)prepare:(NSString *)uid {
    AudioObjectID selfID = 0;
    pid_t pid = getpid();
    UInt32 size = sizeof(selfID);
    AudioObjectPropertyAddress addr = {kAudioHardwarePropertyTranslatePIDToProcessObject,
        kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain};
    OSStatus err = AudioObjectGetPropertyData(kAudioObjectSystemObject,&addr,sizeof(pid),&pid,&size,&selfID);
    if (err || !selfID) return err ?: -1;
    CATapDescription *tap = [[CATapDescription alloc] initExcludingProcesses:@[@(selfID)] andDeviceUID:uid withStream:0];
    tap.privateTap = YES;
    tap.name = @"AirPodsMode Stereo";
    tap.muteBehavior = CATapMutedWhenTapped;
    err = AudioHardwareCreateProcessTap(tap, &_tap);
    if (err) return err;
    AudioStreamBasicDescription asbd = {};
    size = sizeof(asbd);
    addr.mSelector = kAudioTapPropertyFormat;
    err = AudioObjectGetPropertyData(_tap,&addr,0,NULL,&size,&asbd);
    if (err) return err;
    if (asbd.mFormatID != kAudioFormatLinearPCM || !(asbd.mFormatFlags & kAudioFormatFlagIsFloat)
        || asbd.mBitsPerChannel != 32 || asbd.mChannelsPerFrame != 2
        || (asbd.mSampleRate != 44100 && asbd.mSampleRate != 48000))
        return kAudioFormatUnsupportedDataFormatError;
    _rate = asbd.mSampleRate;
    asbd.mFormatFlags = kAudioFormatFlagsNativeFloatPacked;
    asbd.mBytesPerFrame = asbd.mBytesPerPacket = 24;
    asbd.mChannelsPerFrame = 6;
    asbd.mFramesPerPacket = 1;
    AudioChannelLayout layout = {.mChannelLayoutTag=kAudioChannelLayoutTag_MPEG_5_1_A};
    err = CMAudioFormatDescriptionCreate(NULL,&asbd,sizeof(layout),&layout,0,NULL,NULL,&_format);
    if (err) return err;
    NSDictionary *spec = @{
        @kAudioAggregateDeviceNameKey: @"AirPodsMode Stereo",
        @kAudioAggregateDeviceUIDKey: NSUUID.UUID.UUIDString,
        @kAudioAggregateDeviceIsPrivateKey: @YES,
        @kAudioAggregateDeviceTapAutoStartKey: @YES,
        @kAudioAggregateDeviceTapListKey: @[@{@kAudioSubTapUIDKey:tap.UUID.UUIDString}]
    };
    err = AudioHardwareCreateAggregateDevice((__bridge CFDictionaryRef)spec,&_aggregate);
    if (err) return err;
    _renderer = [AVSampleBufferAudioRenderer new];

    _renderer.allowedAudioSpatializationFormats = AVAudioSpatializationFormatMonoStereoAndMultichannel;
    _sync = [AVSampleBufferRenderSynchronizer new];
    [_sync addRenderer:_renderer];
    _sync.delaysRateChangeUntilHasSufficientMediaData = NO;

    err = AudioDeviceCreateIOProcID(_aggregate,capture,&_ring,&_proc);
    if (err) return err;
    err = AudioDeviceStart(_aggregate,_proc);
    if (err) return err;
    _queue = dispatch_queue_create("com.mor3a.spatial",DISPATCH_QUEUE_SERIAL);
    _timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,_queue);
    dispatch_source_set_timer(_timer,DISPATCH_TIME_NOW,10*NSEC_PER_MSEC,NSEC_PER_MSEC);
    __weak Spatial *weakSelf = self;
    _lastData = CFAbsoluteTimeGetCurrent();
    dispatch_source_set_event_handler(_timer, ^{ [weakSelf drain]; });
    dispatch_resume(_timer);
    return 0;
}

- (void)drain {
    if (self.failure) return;
    if (_renderer.status == AVQueuedSampleBufferRenderingStatusFailed ||
        CFAbsoluteTimeGetCurrent() - _lastData > 3) {
        atomic_store(&_ring.error, (int)_renderer.error.code ?: -2);
        return;
    }
    unsigned r = atomic_load(&_ring.read);
    unsigned n = atomic_load(&_ring.write) - r;
    if (!n || !_renderer.readyForMoreMediaData) return;
    _lastData = CFAbsoluteTimeGetCurrent();
    // The timebase includes Bluetooth output latency. Never flush on normal jitter.
    double lead = (double)_frame / _rate - CMTimeGetSeconds(_sync.currentTime);
    if (_playing && (lead < -0.3 || lead > 1.5)) {
        atomic_store(&_ring.error,-3);
        return;
    }
    // Keep stereo in front L/R. Leave the other channels silent.
    float pcm[capacity][6];
    memset(pcm,0,n*sizeof(pcm[0]));
    for (unsigned i=0; i<n; i++)
        memcpy(pcm[i],_ring.samples[(r+i)%capacity],sizeof(_ring.samples[0]));
    atomic_store(&_ring.read,r+n);
    AudioBufferList list = {1,{{6,n*24,pcm}}};
    CMSampleBufferRef buf = NULL;
    CMSampleTimingInfo timing = {CMTimeMake(1,_rate),CMTimeMake(_frame,_rate),kCMTimeInvalid};
    OSStatus err = CMSampleBufferCreate(NULL,NULL,false,NULL,NULL,_format,n,1,&timing,0,NULL,&buf);
    if (!err) err = CMSampleBufferSetDataBufferFromAudioBufferList(buf,NULL,NULL,0,&list);
    if (!err) err = CMSampleBufferSetDataReady(buf);
    if (!err) {
        [_renderer enqueueSampleBuffer:buf];
        _frame += n;
        if (!_playing && _frame >= _rate/20) {
            [_sync setRate:1 time:kCMTimeZero];
            _playing = YES;
        }
    } else atomic_store(&_ring.error,err);
    if (buf) CFRelease(buf);
}

- (void)stop {
    if (_timer) {
        dispatch_source_cancel(_timer);
        dispatch_sync(_queue, ^{});
        _timer = nil;
    }
    [_sync setRate:0 time:kCMTimeZero];
    [_renderer flush];
    _sync = nil;
    _renderer = nil;
    _frame = 0;
    _playing = NO;
    if (_proc) {
        AudioDeviceStop(_aggregate,_proc);
        AudioDeviceDestroyIOProcID(_aggregate,_proc);
        _proc = NULL;
    }
    if (_aggregate) AudioHardwareDestroyAggregateDevice(_aggregate);
    if (_tap) AudioHardwareDestroyProcessTap(_tap);
    _aggregate = _tap = 0;
    if (_format) { CFRelease(_format); _format = NULL; }
}
@end
