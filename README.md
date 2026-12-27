# Signet

Signet is a small iOS sign-in library with a demo app. It is being built to prove its security by attacking itself: one command will run eight attacks and show that each one is refused.

**Where it stands:** a test server that signs users in, and an empty app that shows its name. The app can’t sign in yet, and there is no attack to run.

## Try it

You need a Mac with Xcode and an iPhone 17 simulator. For another simulator, add `SIMULATOR="iPhone Air"`.

```sh
make test
```

It makes the test certificates, builds the app, starts it on the simulator and runs every test. Each step has a time limit, and the logs are in `build`. The simulator stays on for the next run; `make simulator-off` shuts it down.

`make server` starts the test server at `https://localhost:8443` until you press Ctrl-C.

## What is where

| Folder | What it holds |
| --- | --- |
| `Sources/SignetDomain` | The rules of sign-in, without network, Keychain or screen |
| `Sources/SignetData` | The network, the Keychain and the readings from the phone |
| `Sources/SignetKit` | What an app imports |
| `App` | The demo app and its tests |
| `Server` | The test server and its tests |
| `scripts` | What `make` runs |

The three library layers are still empty. The library, the app and the server use no third-party packages.

## The test server

It is a small Swift program for tests and the demo. It must never face the internet.

- **Users:** they are made up: `ayu` with the password `made-up-1`, and `bima` with `made-up-2`.
- **Codes:** a sign-in gives a code that works once, within 60 seconds, and only with the right PKCE verifier. The app swaps it for an ID token signed with ES256, an access token and a refresh token.
- **Reach:** it listens on `127.0.0.1` only. The flag `--lan` opens it to the local network.
- **Keys:** `make setup` makes a test authority and a certificate for `localhost` on your Mac. They last 90 days, stay in `certs` and are never committed. The authority’s own key is thrown away at once. The server keeps its TLS key in memory, not in your login Keychain, and it makes a new signing key each time it starts.
- **Log:** one line for each request, with the address and the result, and never a code or a token.

## What was tested, and on what

- Built with Xcode 27.3 (27C47) and Swift 6.4.4.
- The server was tested on a Mac with macOS 26.6.2.
- The app was tested on the iPhone 17 simulator with iOS 27.3, the one version installed. The app is built for iOS 17 or later, but no earlier version was tested.
- Nothing was tested on a real iPhone.
- The GitHub Actions file, `.github/workflows/checks.yml`, has never run. It is unproven until the first push.
