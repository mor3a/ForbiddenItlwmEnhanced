#import <CoreAudio/AudioHardwareTapping.h>
#import <CoreAudio/CATapDescription.h>
#import "Spatial.h"
#import <AVFoundation/AVFoundation.h>
#import <stdatomic.h>
#import <MediaToolbox/MediaToolbox.h>
#import <unistd.h>

// The device callback only copies PCM. Never allocate or call AVFoundation here.
enum { capacity = 16384 };
typedef struct {
    float samples[capacity][2];
    atomic_uint write, read;
    atomic_int error;
    atomic_uint rendered;
    unsigned rate;
    bool primed;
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

// The processing tap can outlive the player during a route change.
static void retainRing(MTAudioProcessingTapRef tap, void *context, void **storage) {
    *storage = (void *)CFRetain(context);
}
static void releaseRing(MTAudioProcessingTapRef tap) {
    CFRelease(MTAudioProcessingTapGetStorage(tap));
}
static Ring *ringForTap(MTAudioProcessingTapRef tap) {
    return (Ring *)CFDataGetBytePtr(MTAudioProcessingTapGetStorage(tap));
}
static void preparePCM(MTAudioProcessingTapRef tap, CMItemCount maxFrames,
                       const AudioStreamBasicDescription *format) {
    Ring *r = ringForTap(tap);
    if (format->mChannelsPerFrame != 2 || format->mSampleRate != r->rate ||
        format->mBitsPerChannel != 32 || !(format->mFormatFlags & kAudioFormatFlagIsFloat))
        atomic_store(&r->error,kAudioFormatUnsupportedDataFormatError);
}

static void renderPCM(MTAudioProcessingTapRef tap, CMItemCount count,
    MTAudioProcessingTapFlags flags, AudioBufferList *buffers,
    CMItemCount *frames, MTAudioProcessingTapFlags *outFlags) {
    Ring *r = ringForTap(tap);
    OSStatus err = MTAudioProcessingTapGetSourceAudio(tap,count,buffers,outFlags,NULL,frames);
    if (err) { atomic_store(&r->error,err); *frames=0; return; }
    if (*frames <= 0 || atomic_load(&r->error)) return;
    AudioBuffer *a=buffers->mBuffers;
    bool split=buffers->mNumberBuffers==2;
    unsigned n=(unsigned)*frames;
    if ((!split && buffers->mNumberBuffers!=1) || !a->mData ||
        a->mDataByteSize < n*(split?4:8) ||
        (split && (!a[1].mData || a[1].mDataByteSize<n*4))) {
        atomic_store(&r->error,kAudioFormatUnsupportedDataFormatError);
        return;
    }
    atomic_fetch_add(&r->rendered,n);
    unsigned pos=atomic_load(&r->read);
    unsigned available=atomic_load(&r->write)-pos;
    if (!r->primed && available < r->rate/8) return;
    if (available < n) { r->primed=false; return; }
    if (!r->primed) pos += available - MAX(n,r->rate/8);
    r->primed=true;
    float *left=a->mData, *right=split ? a[1].mData : left+1;
    for (unsigned i=0;i<n;i++) {
        unsigned index=(pos+i)%capacity;
        left[i*(split?1:2)]=r->samples[index][0];
        right[i*(split?1:2)]=r->samples[index][1];
    }
    atomic_store(&r->read,pos+n);
}

// AVPlayer needs a timed media track. This sparse file contains only a WAV
// header and silence. Live stereo samples exist exclusively in the RAM ring.
static NSURL *silentTrack(unsigned rate) {
    uint32_t bytes=rate*4*10800;
    uint32_t header[]={0x46464952,bytes+36,0x45564157,0x20746d66,16,0x00020001,
                       rate,rate*4,0x00100004,0x61746164,bytes};
    NSURL *url=[NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSUUID.UUID.UUIDString stringByAppendingPathExtension:@"wav"]]];
    int fd=open(url.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY,0600);
    if (fd<0) return nil;
    BOOL ok=write(fd,header,sizeof(header))==sizeof(header) && !ftruncate(fd,sizeof(header)+bytes);
    close(fd);
    if (!ok) { unlink(url.fileSystemRepresentation); return nil; }
    return url;
}

@implementation Spatial {
    NSMutableData *_storage;
    Ring *_ring;
    AudioObjectID _tap, _aggregate;
    AudioDeviceIOProcID _proc;
    AVPlayer *_player;
    NSURL *_silence;
    unsigned _lastRead, _lastWrite;
    CFAbsoluteTime _lastProgress;
    id _endObserver;
}
- (OSStatus)failure {
    if (!_ring) return 0;
    if (_player.currentItem.status==AVPlayerItemStatusFailed) return (int)_player.currentItem.error.code ?: -2;
    unsigned read=atomic_load(&_ring->rendered), write=atomic_load(&_ring->write);
    if (read!=_lastRead && write!=_lastWrite) {
        _lastRead=read; _lastWrite=write;
        _lastProgress=CFAbsoluteTimeGetCurrent();
    }
    if (CFAbsoluteTimeGetCurrent()-_lastProgress>5) return -3;
    return atomic_load(&_ring->error);
}
- (OSStatus)start:(NSString *)uid {
    [self stop];
    _storage=[NSMutableData dataWithLength:sizeof(Ring)];
    _ring=_storage.mutableBytes;
    OSStatus err=[self prepare:uid];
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
    _ring->rate=(unsigned)asbd.mSampleRate;
    _silence=silentTrack(_ring->rate);
    if (!_silence) return -4;
    AVURLAsset *asset=[AVURLAsset URLAssetWithURL:_silence options:nil];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    AVAssetTrack *track=[asset tracksWithMediaType:AVMediaTypeAudio].firstObject;
#pragma clang diagnostic pop
    if (!track) return -5;
    AVMutableAudioMixInputParameters *params=[AVMutableAudioMixInputParameters audioMixInputParametersWithTrack:track];
    MTAudioProcessingTapCallbacks cb={};
    cb.clientInfo=(__bridge void *)_storage;
    cb.init=retainRing;
    cb.finalize=releaseRing;
    cb.prepare=preparePCM;
    cb.process=renderPCM;
    MTAudioProcessingTapRef processor=NULL;
    err=MTAudioProcessingTapCreate(NULL,&cb,kMTAudioProcessingTapCreationFlag_PostEffects,&processor);
    if (err) return err;
    params.audioTapProcessor=processor;
    CFRelease(processor);
    AVMutableAudioMix *mix=[AVMutableAudioMix audioMix];
    mix.inputParameters=@[params];
    AVPlayerItem *item=[AVPlayerItem playerItemWithAsset:asset];
    item.audioMix=mix;
    item.allowedAudioSpatializationFormats=AVAudioSpatializationFormatMonoAndStereo;
    _player=[AVPlayer playerWithPlayerItem:item];
    __weak AVPlayer *weakPlayer=_player;
    _endObserver=[NSNotificationCenter.defaultCenter addObserverForName:AVPlayerItemDidPlayToEndTimeNotification
        object:item queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            [weakPlayer seekToTime:kCMTimeZero completionHandler:^(BOOL done){ if(done) [weakPlayer play]; }];
        }];
    NSDictionary *spec = @{
        @kAudioAggregateDeviceNameKey: @"AirPodsMode Stereo",
        @kAudioAggregateDeviceUIDKey: NSUUID.UUID.UUIDString,
        @kAudioAggregateDeviceIsPrivateKey: @YES,
        @kAudioAggregateDeviceTapAutoStartKey: @YES,
        @kAudioAggregateDeviceTapListKey: @[@{@kAudioSubTapUIDKey:tap.UUID.UUIDString}]
    };
    err = AudioHardwareCreateAggregateDevice((__bridge CFDictionaryRef)spec,&_aggregate);
    if (err) return err;
    err=AudioDeviceCreateIOProcID(_aggregate,capture,_ring,&_proc);
    if (err) return err;
    err=AudioDeviceStart(_aggregate,_proc);
    if (err) return err;
    _lastProgress=CFAbsoluteTimeGetCurrent();
    [_player play];
    return 0;
}

- (void)stop {
    if (_endObserver) [NSNotificationCenter.defaultCenter removeObserver:_endObserver];
    _endObserver=nil;
    [_player pause];
    [_player replaceCurrentItemWithPlayerItem:nil];
    _player=nil;
    if (_silence) unlink(_silence.fileSystemRepresentation);
    _silence=nil;
    if (_proc) {
        AudioDeviceStop(_aggregate,_proc);
        AudioDeviceDestroyIOProcID(_aggregate,_proc);
        _proc = NULL;
    }
    if (_aggregate) AudioHardwareDestroyAggregateDevice(_aggregate);
    if (_tap) AudioHardwareDestroyProcessTap(_tap);
    _aggregate = _tap = 0;
    _ring=NULL;
    _storage=nil;
}
@end
