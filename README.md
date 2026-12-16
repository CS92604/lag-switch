# Lag Switch

A small Windows tool for testing how a game handles lag. Press a hotkey to cut traffic or freeze a process, then press it again to restore.

## Modes

| Mode | Effect | Default key |
|---|---|---|
| Block both directions | Nothing in or out | F8 |
| Block inbound | Stop receiving | F9 |
| Block outbound | Stop sending | F10 |
| Freeze process | Suspend one program | F11 |

Each mode can be toggle or hold, and every key can be rebound in the window.

## Build

Needs Visual Studio 2022 Community with the C++ tools. Run `build.bat`. For another edition, edit the `vcvars64.bat` path in that file.

## Use

Run `lagswitch.exe` and accept the admin prompt. Blocking uses temporary Windows Firewall rules, so the firewall must be on. Traffic to localhost is not blocked.

Settings are saved to `lagswitch.ini` next to the exe. See `lagswitch.example.ini` for the options.

If the app is killed while a mode is on, start it again to clear the firewall rules. End a frozen process from Task Manager.

## Note

Use it on your own games and test setups. Using it against other players online breaks most games' rules.
