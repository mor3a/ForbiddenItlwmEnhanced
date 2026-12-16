import Cocoa
import CoreAudio
import Darwin

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let defaults = UserDefaults.standard
    private let autoHandsFreeLockKey = "autoHandsFreeLock"
    private let preferredNonBTInputUIDKey = "preferredNonBTInputUID"

    private var statusItem: NSStatusItem!
    private var deviceItem = NSMenuItem(title: "Device: —", action: nil, keyEquivalent: "")
    private var modeItem = NSMenuItem(title: "Mode: —", action: nil, keyEquivalent: "")
    private var micItem = NSMenuItem(title: "Mic: Idle", action: nil, keyEquivalent: "")
    private var defaultInputItem = NSMenuItem(title: "Default Input: —", action: nil, keyEquivalent: "")
    private var rateItem = NSMenuItem(title: "Sample Rate: —", action: nil, keyEquivalent: "")

    private lazy var lockItem: NSMenuItem = {
        let item = NSMenuItem(title: "Auto-HandsFree Lock", action: #selector(toggleAutoHandsFreeLock), keyEquivalent: "")
        item.target = self
        return item
    }()

    private var lockStatusItem: NSMenuItem = {
        let item = NSMenuItem(title: "Lock Status: Off", action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }()

    private var watchedDevices: Set<AudioObjectID> = []
    private var timer: Timer?

    private var hadAirPodsInput = false
    private var airPodsConnectedAt: Date = .distantPast
    private let connectGraceSeconds: TimeInterval = 4.0
    private var kernelLockAvailable = false

    private let listenerQueue = DispatchQueue.main

    private var autoHandsFreeLock: Bool {
        get { defaults.bool(forKey: autoHandsFreeLockKey) }
        set { defaults.set(newValue, forKey: autoHandsFreeLockKey) }
    }

    private var preferredNonBTInputUID: String? {
        get { defaults.string(forKey: preferredNonBTInputUIDKey) }
        set { defaults.set(newValue, forKey: preferredNonBTInputUIDKey) }
    }

    private var spatialSession: AnyObject?
    private var spatialUID: String?
    private var spatialEnabled = UserDefaults.standard.bool(forKey: "spatialAllApps")
    private lazy var spatialItem: NSMenuItem = {
        let item = NSMenuItem(title: "Spatial Audio (All Apps)", action: #selector(toggleSpatial), keyEquivalent: "")
        item.target = self
        return item
    }()

    @objc private func toggleSpatial() {
        spatialEnabled.toggle()
        UserDefaults.standard.set(spatialEnabled, forKey: "spatialAllApps")
        refresh()
    }

    private func updateSpatial() {
        guard #available(macOS 14.2, *) else { return }
        var id: AudioObjectID = 0
        var size = UInt32(MemoryLayout.size(ofValue: id))
        var address = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyDefaultOutputDevice,
            mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
        let ok = AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size, &id) == noErr
        let eligible = spatialEnabled && ok && id != 0 && isBluetooth(id)
            && deviceName(id)?.localizedCaseInsensitiveContains("AirPods") == true && sampleRate(id) >= 44100
        let uid = eligible ? deviceUID(id) : nil
        var error: OSStatus = 0
        if let session = spatialSession as? Spatial {
            error = session.failure
            if uid != spatialUID || error != 0 {
                session.stop()
                spatialSession = nil
                spatialUID = nil
            }
        }
        if let uid = uid, spatialSession == nil, error == 0 {
            let session = Spatial()
            error = session.start(uid)
            if error == 0 {
                spatialSession = session
                spatialUID = uid
            }
        }
        if error != 0 {
            spatialEnabled = false
            UserDefaults.standard.set(false, forKey: "spatialAllApps")
            let alert = NSAlert()
            alert.messageText = "Spatial Audio stopped (\(error))"
            alert.informativeText = "Normal output restored. Check System Audio Recording permission and reconnect AirPods before retrying."
            DispatchQueue.main.async { alert.runModal() }
        }
        spatialItem.state = spatialEnabled ? .on : .off
        spatialItem.title = spatialEnabled && uid == nil ? "Spatial Audio (Waiting for AirPods)" : "Spatial Audio (All Apps)"
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        defaults.register(defaults: [autoHandsFreeLockKey: false])

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.title = "🎧 —"

        let menu = NSMenu()
        menu.addItem(deviceItem)
        menu.addItem(modeItem)
        menu.addItem(micItem)
        menu.addItem(defaultInputItem)
        menu.addItem(rateItem)
        menu.addItem(.separator())
        if #available(macOS 14.2, *) { menu.addItem(spatialItem) }
        menu.addItem(lockItem)
        menu.addItem(lockStatusItem)
        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Quit", action: #selector(quit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
        menu.addItem(.separator())
        let noteItem = NSMenuItem(title: "ForbiddenItlwm fork by mor3a", action: nil, keyEquivalent: "")
        noteItem.isEnabled = false
        menu.addItem(noteItem)
        statusItem.menu = menu

        hadAirPodsInput = hasAirPodsInputDevice()
        installSystemListeners()
        refresh()

        // Gentle local CoreAudio HAL fallback timer (never touches CoreBluetooth/SDP)
        timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    @objc private func toggleAutoHandsFreeLock() {
        autoHandsFreeLock.toggle()
        if autoHandsFreeLock {
            enforceAutoHandsFreeLock(forceRestore: true)
        }
        refresh()
    }

    @objc private func quit() {
        _ = setKernelHfpLock(false)
        NSApp.terminate(nil)
    }

    func applicationWillTerminate(_ notification: Notification) {
        if #available(macOS 14.2, *) { (spatialSession as? Spatial)?.stop() }
        _ = setKernelHfpLock(false)
    }

    private func installSystemListeners() {
        let sys = AudioObjectID(kAudioObjectSystemObject)
        let selectors: [AudioObjectPropertySelector] = [
            kAudioHardwarePropertyDevices,
            kAudioHardwarePropertyDefaultOutputDevice,
            kAudioHardwarePropertyDefaultInputDevice
        ]
        for sel in selectors {
            var addr = AudioObjectPropertyAddress(
                mSelector: sel,
                mScope: kAudioObjectPropertyScopeGlobal,
                mElement: kAudioObjectPropertyElementMain
            )
            AudioObjectAddPropertyListenerBlock(sys, &addr, listenerQueue) { [weak self] _, _ in
                guard let self = self else { return }
                if sel == kAudioHardwarePropertyDevices || sel == kAudioHardwarePropertyDefaultInputDevice {
                    self.handleAudioChange()
                }
                self.refresh()
            }
        }
    }

    private func installDeviceListeners(_ dev: AudioObjectID) {
        guard !watchedDevices.contains(dev) else { return }
        watchedDevices.insert(dev)
        let selectors: [AudioObjectPropertySelector] = [
            kAudioDevicePropertyNominalSampleRate,
            kAudioDevicePropertyDeviceIsRunningSomewhere
        ]
        for sel in selectors {
            var addr = AudioObjectPropertyAddress(
                mSelector: sel,
                mScope: kAudioObjectPropertyScopeGlobal,
                mElement: kAudioObjectPropertyElementMain
            )
            AudioObjectAddPropertyListenerBlock(dev, &addr, listenerQueue) { [weak self] _, _ in
                self?.refresh()
            }
        }
    }

    private func handleAudioChange() {
        let hasAirPodsInNow = hasAirPodsInputDevice()
        if !hadAirPodsInput && hasAirPodsInNow {
            airPodsConnectedAt = Date()
        }
        hadAirPodsInput = hasAirPodsInNow
        enforceAutoHandsFreeLock(forceRestore: false)
    }

    private func setKernelHfpLock(_ locked: Bool) -> Bool {
        var val: Int32 = locked ? 1 : 0
        let ok = sysctlbyname("kern.btleadv_hfp_lock", nil, nil, &val, MemoryLayout<Int32>.size) == 0
        kernelLockAvailable = ok
        return ok
    }

    private func hasAirPodsInputDevice() -> Bool {
        for dev in allDevices() {
            guard isBluetooth(dev) else { continue }
            guard let name = deviceName(dev), name.localizedCaseInsensitiveContains("AirPods") else {
                continue
            }
            if hasChannels(dev, scope: kAudioDevicePropertyScopeInput) {
                return true
            }
        }
        return false
    }

    private func allDevices() -> [AudioObjectID] {
        let sys = AudioObjectID(kAudioObjectSystemObject)
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDevices,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(sys, &addr, 0, nil, &size) == noErr, size > 0 else {
            return []
        }
        let count = Int(size) / MemoryLayout<AudioObjectID>.size
        var ids = [AudioObjectID](repeating: 0, count: count)
        guard AudioObjectGetPropertyData(sys, &addr, 0, nil, &size, &ids) == noErr else {
            return []
        }
        return ids
    }

    private func readCFStringProperty(_ dev: AudioObjectID, selector: AudioObjectPropertySelector) -> String? {
        var addr = AudioObjectPropertyAddress(
            mSelector: selector,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var unmanaged: Unmanaged<CFString>?
        var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
        let status = withUnsafeMutablePointer(to: &unmanaged) { ptr in
            AudioObjectGetPropertyData(dev, &addr, 0, nil, &size, ptr)
        }
        guard status == noErr, let cfStr = unmanaged?.takeRetainedValue() else {
            return nil
        }
        return cfStr as String
    }

    private func deviceName(_ dev: AudioObjectID) -> String? {
        readCFStringProperty(dev, selector: kAudioObjectPropertyName)
    }

    private func deviceUID(_ dev: AudioObjectID) -> String? {
        readCFStringProperty(dev, selector: kAudioDevicePropertyDeviceUID)
    }

    private func transportType(_ dev: AudioObjectID) -> UInt32 {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyTransportType,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var val: UInt32 = 0
        var size = UInt32(MemoryLayout<UInt32>.size)
        AudioObjectGetPropertyData(dev, &addr, 0, nil, &size, &val)
        return val
    }

    private func isBluetooth(_ dev: AudioObjectID) -> Bool {
        let t = transportType(dev)
        return t == kAudioDeviceTransportTypeBluetooth || t == kAudioDeviceTransportTypeBluetoothLE
    }

    private func defaultInputDevice() -> AudioObjectID {
        let sys = AudioObjectID(kAudioObjectSystemObject)
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDefaultInputDevice,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var dev = AudioObjectID(kAudioObjectUnknown)
        var size = UInt32(MemoryLayout<AudioObjectID>.size)
        guard AudioObjectGetPropertyData(sys, &addr, 0, nil, &size, &dev) == noErr else {
            return AudioObjectID(kAudioObjectUnknown)
        }
        return dev
    }

    private func setDefaultInputDevice(_ dev: AudioObjectID) -> Bool {
        let sys = AudioObjectID(kAudioObjectSystemObject)
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDefaultInputDevice,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var target = dev
        let size = UInt32(MemoryLayout<AudioObjectID>.size)
        return AudioObjectSetPropertyData(sys, &addr, 0, nil, size, &target) == noErr
    }

    private func findPreferredNonBluetoothInput() -> AudioObjectID {
        let candidates = allDevices().filter {
            hasChannels($0, scope: kAudioDevicePropertyScopeInput) && !isBluetooth($0)
        }
        if let savedUID = preferredNonBTInputUID,
           let matched = candidates.first(where: { deviceUID($0) == savedUID }) {
            return matched
        }
        if let builtIn = candidates.first(where: { transportType($0) == kAudioDeviceTransportTypeBuiltIn }) {
            return builtIn
        }
        if let nonAggregate = candidates.first(where: { transportType($0) != kAudioDeviceTransportTypeAggregate }) {
            return nonAggregate
        }
        return candidates.first ?? AudioObjectID(kAudioObjectUnknown)
    }

    private func enforceAutoHandsFreeLock(forceRestore: Bool = false) {
        let cur = defaultInputDevice()
        guard cur != AudioObjectID(kAudioObjectUnknown) else { return }

        if !isBluetooth(cur) {
            if let uid = deviceUID(cur) {
                preferredNonBTInputUID = uid
            }
            return
        }

        guard autoHandsFreeLock else { return }

        let withinConnectWindow = Date().timeIntervalSince(airPodsConnectedAt) <= connectGraceSeconds
        guard forceRestore || withinConnectWindow else {
            // User manually selected AirPods mic after connection; lift lock automatically.
            return
        }

        let target = findPreferredNonBluetoothInput()
        if target != AudioObjectID(kAudioObjectUnknown) && target != cur && !isBluetooth(target) {
            _ = setDefaultInputDevice(target)
        }
    }

    private func hasChannels(_ dev: AudioObjectID, scope: AudioObjectPropertyScope) -> Bool {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyStreamConfiguration,
            mScope: scope,
            mElement: kAudioObjectPropertyElementMain
        )
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(dev, &addr, 0, nil, &size) == noErr, size > 0 else {
            return false
        }
        let buf = UnsafeMutableRawPointer.allocate(byteCount: Int(size), alignment: MemoryLayout<AudioBufferList>.alignment)
        defer { buf.deallocate() }
        guard AudioObjectGetPropertyData(dev, &addr, 0, nil, &size, buf) == noErr else {
            return false
        }
        let list = buf.assumingMemoryBound(to: AudioBufferList.self)
        let n = Int(list.pointee.mNumberBuffers)
        let buffers = UnsafeMutableAudioBufferListPointer(list)
        for i in 0..<n where buffers[i].mNumberChannels > 0 {
            return true
        }
        return false
    }

    private func sampleRate(_ dev: AudioObjectID) -> Double {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyNominalSampleRate,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var rate: Double = 0
        var size = UInt32(MemoryLayout<Double>.size)
        AudioObjectGetPropertyData(dev, &addr, 0, nil, &size, &rate)
        return rate
    }

    private func isRunning(_ dev: AudioObjectID) -> Bool {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyDeviceIsRunningSomewhere,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var running: UInt32 = 0
        var size = UInt32(MemoryLayout<UInt32>.size)
        AudioObjectGetPropertyData(dev, &addr, 0, nil, &size, &running)
        return running != 0
    }

    private func refresh() {
        updateSpatial()
        var outDev: AudioObjectID?
        var inDev: AudioObjectID?
        var displayName = ""

        for dev in allDevices() {
            guard isBluetooth(dev) else { continue }
            guard let name = deviceName(dev), name.localizedCaseInsensitiveContains("AirPods") else {
                continue
            }
            displayName = name
            installDeviceListeners(dev)
            if hasChannels(dev, scope: kAudioDevicePropertyScopeOutput) {
                outDev = dev
            }
            if hasChannels(dev, scope: kAudioDevicePropertyScopeInput) {
                inDev = dev
            }
        }

        let curDefaultIn = defaultInputDevice()
        let curDefaultInName = curDefaultIn != AudioObjectID(kAudioObjectUnknown) ? (deviceName(curDefaultIn) ?? "Unknown") : "None"
        let userPickedBT = curDefaultIn != AudioObjectID(kAudioObjectUnknown) && isBluetooth(curDefaultIn)
        let shouldLockKernel = autoHandsFreeLock && !userPickedBT
        _ = setKernelHfpLock(shouldLockKernel)

        defaultInputItem.title = "Default Input: \(curDefaultInName)"
        lockItem.state = autoHandsFreeLock ? .on : .off
        if !autoHandsFreeLock {
            lockStatusItem.title = "Lock Status: Off"
        } else if userPickedBT {
            lockStatusItem.title = "Lock Status: Paused (AirPods Mic Selected)"
        } else if kernelLockAvailable {
            lockStatusItem.title = "Lock Status: Active (Kernel HCI)"
        } else {
            lockStatusItem.title = "Lock Status: Active (Reboot for Kernel HCI)"
        }

        if outDev == nil && inDev == nil {
            statusItem.button?.title = "🎧 —"
            deviceItem.title = "AirPods not connected"
            modeItem.title = "Mode: —"
            micItem.title = "Mic: —"
            rateItem.title = "Sample Rate: —"
            return
        }

        let outRate = outDev.map { sampleRate($0) } ?? 0
        let inRate = inDev.map { sampleRate($0) } ?? 0
        let inRunning = inDev.map { isRunning($0) } ?? false
        let outRunning = outDev.map { isRunning($0) } ?? false

        deviceItem.title = "Device: \(displayName)"
        let micSuffix = inRunning ? " 🎤" : ""

        if inRunning || outRate == 24000 || outRate == 16000 || outRate == 8000 {
            let r = inRate > 0 ? inRate : outRate
            if r == 24000 {
                statusItem.button?.title = "🎧 24k AAC-ELD\(micSuffix)"
                modeItem.title = "Mode: UWBS (24 kHz AAC-ELD)"
            } else if r == 16000 {
                statusItem.button?.title = "🎧 16k mSBC\(micSuffix)"
                modeItem.title = "Mode: WBS (16 kHz mSBC)"
            } else if r == 8000 {
                statusItem.button?.title = "🎧 8k CVSD\(micSuffix)"
                modeItem.title = "Mode: CVSD (8 kHz)"
            } else {
                statusItem.button?.title = "🎧 SCO \(Int(r / 1000))k\(micSuffix)"
                modeItem.title = "Mode: Hands-Free (\(Int(r)) Hz)"
            }
        } else {
            let r = outRate > 0 ? outRate : 48000
            let khz = r == 44100 ? "44.1k" : "\(Int(r / 1000))k"
            statusItem.button?.title = "🎧 A2DP \(khz)\(micSuffix)"
            modeItem.title = "Mode: A2DP (High Quality)"
        }

        micItem.title = inRunning ? "Mic: Active (\(Int(inRate)) Hz)" : "Mic: Idle"
        let outStr = outDev != nil ? "\(Int(outRate)) Hz\(outRunning ? " (active)" : "")" : "—"
        let inStr = inDev != nil ? "\(Int(inRate)) Hz\(inRunning ? " (active)" : "")" : "—"
        rateItem.title = "Output: \(outStr)  |  Input: \(inStr)"
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
