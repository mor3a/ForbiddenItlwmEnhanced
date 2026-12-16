# AirPodsMode

Lightweight macOS menu bar utility bundled with the `ForbiddenItlwm` fork by `mor3a`.

## Features

- **Live Codec & Sample Rate Status** in the menu bar:
  - `🎧 A2DP 48k` (or `44.1k`) when playing high-quality stereo audio
  - `🎧 24k AAC-ELD 🎤` (`UWBS` Hands-Free via `-btleadvhfpcodec`)
  - `🎧 16k mSBC 🎤` (`WBS`)
  - `🎧 8k CVSD 🎤`
- **Live Microphone Activity Indicator** (`🎤` in menu bar + active/idle status in dropdown).
- **Auto-HandsFree Lock** (off by default):
  - When enabled, blocks macOS from automatically switching Default Input to AirPods on connection and sets `kern.btleadv_hfp_lock=1` in `BTLEAdvFixup.kext` to block unwanted HFP SCO setup (`0x0428` / `0x043D`) at the kernel HCI level so AirPods stay in high-quality A2DP mode even if apps like WhatsApp try to open SCO.
  - Automatically lifts (`kern.btleadv_hfp_lock=0`, `Lock Status: Paused (AirPods Mic Selected)`) whenever you manually select AirPods as your input device in macOS System Settings → Sound, allowing Hands-Free (`24 kHz AAC-ELD`) when you actually want it.

## Spatial Audio (All Apps)

On macOS 14.2 or later, select AirPods as the default stereo output and enable **Spatial Audio (All Apps)**. Allow system audio capture when prompted. The switch starts off and remembers your choice. Turn it off or quit to restore direct playback. The app pauses routing when the default output leaves AirPods or switches to a low-rate call profile.

This experimental mode requires working native Spatial Audio and Mono Audio turned off. It routes capturable app audio from the AirPods output through a private Core Audio tap, excluding AirPodsMode itself. The captured stereo samples stay in memory. AVPlayer uses a temporary sparse WAV containing silence as a playback clock. A processing tap supplies the live left and right channels before macOS applies Spatialize Stereo. No gain or synthetic surround channels are added. Use Control Center to select Fixed or Head Tracked when available. It does not decode Atmos or preserve an original surround mix. macOS controls spatial rendering and head tracking. Protected content may bypass capture. Expect extra latency, especially for video, calls and games.

## Build & Install

```bash
chmod +x build.sh
./build.sh --install
open -a /Applications/AirPodsMode.app
```
