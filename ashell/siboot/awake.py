"""Silent audio that keeps a-Shell running behind an app whose JIT requests
siboot answers (device/jit.py): a request that comes while a-Shell is
stopped is never answered, and on a device with TXM the app cannot go on
without it (BariStore's owner, 1.3.3-alpha.1: "yalnızca gerekliyse", only then). As
StikDebug's BackgroundAudioManager does: the playback category mixed with
other apps' sound (the app's own plays on; a mixed sound has no Now Playing
entry), an AVAudioEngine looping a second of silence, checked every 2 s (the
app's sound can take the session away). a-Shell has the audio background
mode and Python runs in its process: AVFoundation is called through ctypes.
Elsewhere (Linux, tests) there is no Objective-C runtime and nothing is
kept running."""

import ctypes
import threading

from .log import line as log

MIX_WITH_OTHERS = 1             # AVAudioSessionCategoryOptionMixWithOthers
NOTIFY_OTHERS = 1               # AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation
LOOPS = 1                       # AVAudioPlayerNodeBufferLoops
ID = ctypes.c_void_p

_lock = threading.Lock()
_holders = 0
_done = None


class ObjC:
    """objc_msgSend with the types of each call, in an autorelease pool."""

    def __init__(self):
        self.lib = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        ctypes.CDLL("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
        self.lib.objc_getClass.restype = ID
        self.lib.objc_getClass.argtypes = [ctypes.c_char_p]
        self.lib.sel_registerName.restype = ID
        self.lib.sel_registerName.argtypes = [ctypes.c_char_p]
        self.lib.objc_autoreleasePoolPush.restype = ID
        self.lib.objc_autoreleasePoolPop.argtypes = [ID]
        self.send = ctypes.cast(self.lib.objc_msgSend, ID).value

    def cls(self, name):
        c = self.lib.objc_getClass(name.encode())
        if not c:
            raise OSError("no class %s" % name)
        return c

    def call(self, restype, obj, selector, *args):
        """[obj selector…] with `args` as (ctype, value) pairs."""
        f = ctypes.CFUNCTYPE(restype, ID, ID, *(t for t, _ in args))(self.send)
        return f(obj, self.lib.sel_registerName(selector.encode()), *(v for _, v in args))

    def new(self, name):
        return self.call(ID, self.call(ID, self.cls(name), "alloc"), "init")

    def string(self, text):
        return self.call(ID, self.cls("NSString"), "stringWithUTF8String:", (ctypes.c_char_p, text.encode()))

    def pool(self):
        return self.lib.objc_autoreleasePoolPush()

    def drain(self, pool):
        self.lib.objc_autoreleasePoolPop(pool)


class Silence:
    """One AVAudioEngine playing silence; the session's category as it was
    before is set again at the end."""

    def __init__(self):
        o = self.o = ObjC()
        self.category = self.engine = self.player = None
        pool = o.pool()
        try:
            self.session = o.call(ID, o.cls("AVAudioSession"), "sharedInstance")
            self.category = o.call(ID, o.call(ID, self.session, "category"), "retain")
            self.options = o.call(ctypes.c_ulong, self.session, "categoryOptions")
            if not o.call(ctypes.c_bool, self.session, "setCategory:withOptions:error:",
                          (ID, o.string("AVAudioSessionCategoryPlayback")), (ctypes.c_ulong, MIX_WITH_OTHERS),
                          (ID, None)):
                raise OSError("the audio session refused its category")
            o.call(ctypes.c_bool, self.session, "setActive:error:", (ctypes.c_bool, True), (ID, None))
            self.engine, self.player = o.new("AVAudioEngine"), o.new("AVAudioPlayerNode")
            o.call(None, self.engine, "attachNode:", (ID, self.player))
            mixer = o.call(ID, self.engine, "mainMixerNode")
            form = o.call(ID, mixer, "outputFormatForBus:", (ctypes.c_ulong, 0))
            frames = int(o.call(ctypes.c_double, form, "sampleRate")) if form else 0
            if not (self.engine and self.player and frames and o.call(ctypes.c_uint32, form, "channelCount")):
                # AVAudioEngine raises an Objective-C exception on what follows without them: a-Shell would end.
                raise OSError("no audio output")
            o.call(None, self.engine, "connect:to:format:", (ID, self.player), (ID, mixer), (ID, form))
            # A new buffer is zeros: silence.
            buffer = o.call(ID, o.call(ID, o.cls("AVAudioPCMBuffer"), "alloc"), "initWithPCMFormat:frameCapacity:",
                            (ID, form), (ctypes.c_uint32, frames))
            if not buffer:
                raise OSError("no audio buffer")
            o.call(None, buffer, "setFrameLength:", (ctypes.c_uint32, frames))
            o.call(None, self.player, "scheduleBuffer:atTime:options:completionHandler:", (ID, buffer), (ID, None),
                   (ctypes.c_ulong, LOOPS), (ID, None))
            o.call(None, buffer, "release")
            self.check()
        except Exception:
            self.close()
            raise
        finally:
            o.drain(pool)

    def check(self):
        """Plays again if it stopped (another app's sound took the session)."""
        o = self.o
        pool = o.pool()
        try:
            if o.call(ctypes.c_bool, self.engine, "isRunning") and o.call(ctypes.c_bool, self.player, "isPlaying"):
                return
            o.call(ctypes.c_bool, self.session, "setActive:error:", (ctypes.c_bool, True), (ID, None))
            if not o.call(ctypes.c_bool, self.engine, "isRunning") and \
                    not o.call(ctypes.c_bool, self.engine, "startAndReturnError:", (ID, None)):
                # A player node told to play while its engine stops raises an exception: not asked.
                raise OSError("the audio engine did not start")
            o.call(None, self.player, "play")
        finally:
            o.drain(pool)

    def close(self):
        """Stops, and sets the session as it was (a message to nil does
        nothing: this also undoes an engine made halfway)."""
        o = self.o
        pool = o.pool()
        try:
            o.call(None, self.player, "stop")
            o.call(None, self.engine, "stop")
            if self.category:
                o.call(ctypes.c_bool, self.session, "setActive:withOptions:error:", (ctypes.c_bool, False),
                       (ctypes.c_ulong, NOTIFY_OTHERS), (ID, None))
                o.call(ctypes.c_bool, self.session, "setCategory:withOptions:error:", (ID, self.category),
                       (ctypes.c_ulong, self.options), (ID, None))
            for x in (self.player, self.engine, self.category):
                o.call(None, x, "release")
        finally:
            o.drain(pool)


def _keep(done):
    try:
        silence = Silence()
    except Exception as e:
        log("awake: no silent audio: %s" % e)
        return
    log("awake: silent audio on")
    try:
        while not done.wait(2):
            try:
                silence.check()
            except Exception as e:
                log("awake: %s" % e)
    finally:
        silence.close()
        log("awake: silent audio off")


def hold():
    """Keeps a-Shell running until the function returned is called (once);
    holds overlap."""
    global _holders, _done
    with _lock:
        _holders += 1
        if _holders == 1:
            _done = threading.Event()
            threading.Thread(target=_keep, args=(_done,), daemon=True, name="awake").start()
    released = []

    def release():
        global _holders
        with _lock:
            if released:
                return
            released.append(True)
            _holders -= 1
            if _holders == 0:
                _done.set()
    return release
