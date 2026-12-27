# Signet

Signet is a small iOS sign-in library with a demo app. It is being built to prove its security by attacking itself: one command will run eight attacks and show that each one is refused.

**Where it stands:** the project, the package and an empty app that shows its name. There is no sign-in yet and no attack to run.

## Try it

You need a Mac with Xcode and an iPhone 17 simulator. For another simulator, add `SIMULATOR="iPhone Air"`.

```sh
make test
```

It builds the app, starts it on the simulator and runs every test. Each step has a time limit, and the logs are in `build`. The simulator stays on for the next run; `make simulator-off` shuts it down.

## What is where

| Folder | What it holds |
| --- | --- |
| `Sources/SignetDomain` | The rules of sign-in, without network, Keychain or screen |
| `Sources/SignetData` | The network, the Keychain and the readings from the phone |
| `Sources/SignetKit` | What an app imports |
| `App` | The demo app and its tests |
| `scripts` | What `make` runs |

The three library layers are still empty. The library and the app use no third-party packages.

## What was tested, and on what

- Built with Xcode 27.3 (27C47) and Swift 6.4.4.
- Tested on the iPhone 17 simulator with iOS 27.3, the one version installed. The app is built for iOS 17 or later, but no earlier version was tested.
- Nothing was tested on a real iPhone.
- The GitHub Actions file, `.github/workflows/checks.yml`, has never run. It is unproven until the first push.
