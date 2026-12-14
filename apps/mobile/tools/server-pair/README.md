# T3 Voice: requests from the main Mac

The helper works with the existing T3 desktop host and its bundled CLI. It uses the default
`~/.t3` instance, not a second server. This build targets the separate `sa.fawaz.t3voice` iOS app.
Only use a trusted Mac. Network access must already be enabled in T3 Code → Settings → Sharing & access.

## Set up once

Build from the repository root on the Mac:

```sh
mkdir -p ~/.local/bin
swiftc -O apps/mobile/modules/t3-web-socket/ios/PairingChannel.swift \
  apps/mobile/tools/server-pair/main.swift -o ~/.local/bin/t3-voice-pair
xcrun devicectl list devices
~/.local/bin/t3-voice-pair --enroll <paired-iPhone-CoreDevice-UUID>
```

Enrollment uses an already trusted Xcode device connection to deliver a random per-installation key,
not a T3 login. Open the installed app after enrollment. It imports the file from its private cache
into this device's Keychain and removes the file. The Mac keeps its copy at
`~/.config/t3-voice/phone.key` (owner only). Never commit or share it. Enrolling again replaces the
Mac's previous phone key; enroll only your own device. Remove the Mac key to disable future requests
from this helper. Re-enroll to replace a lost key. To revoke an existing session, use **Sharing &
access** on the server; key rotation alone does not revoke T3 sessions.

## Send a request

1. On the phone open **Settings → Environments → + → Pair via server request** and allow Local Network
   access. Keep this screen open. If access was denied, use **Open Settings** and start again.
2. On the Mac run `~/.local/bin/t3-voice-pair` for Bonjour discovery. To target the phone's private
   IPv4 address directly, run `~/.local/bin/t3-voice-pair --phone 100.x.y.z` with its actual Tailscale
   address. Both peers must have connectivity: TCP 43773 to the phone and the T3 port back to the Mac.
   No port forwarding or subnet sweep is needed.
3. Check the server name and address, then **Accept** or **Decline**. Accept grants normal T3 client
   access including terminal and agent execution. Existing environments aren't replaced.

A 90-second, foreground-only listener advertises a random Bonjour name. The sender uses TLS-PSK;
no login is advertised. After acceptance, the helper exchanges a short-lived, one-use T3 pairing
grant over loopback with the phone's DPoP proof. It returns only the bound session over TLS.
Subsequent traffic uses the host's normal direct HTTP/WebSocket route, not this pairing channel.
Use a trusted LAN or the Tailscale address on untrusted Wi-Fi. QR and manual pairing remain available.

Test the shared protocol on macOS with
`swiftc apps/mobile/modules/t3-web-socket/ios/PairingChannel.swift apps/mobile/tools/server-pair/test/main.swift -o /tmp/t3-pair-test && /tmp/t3-pair-test`.
