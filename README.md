# Signet

Signet is a small iOS sign-in library with a demo app. It is being built to prove its security by attacking itself: one command will run eight attacks and show that each one is refused.

**Where it stands:** the demo app signs a user in on the page of a test server, and two of the eight attacks, D2 and D3, are refused. The app forgets the tokens when it closes.

## Try it

You need a Mac with Xcode and an iPhone 17 simulator. For another simulator, add `SIMULATOR="iPhone Air"`.

```sh
make test
```

It makes the test certificates, builds the app, starts it on the simulator and runs every test. Each step has a time limit, and the logs are in `build`. The simulator stays on for the next run; `make simulator-off` shuts it down.

```sh
make drill
```

It attacks the library in the same simulator and shows what happened.

`make server` starts the test server at `https://localhost:8443` until you press Ctrl-C. Stop it before `make test` or `make drill`, because they start their own.

**Your simulator will trust one more certificate authority:** both commands add the test authority from `certs`. `make setup` throws that authority’s key away, so nobody can sign anything else with it. Your Mac doesn’t trust it.

## Sign in from an app

```swift
import SignetKit

let client = SignetClient(settings: SignInSettings(
    issuer: "https://localhost:8443",
    clientID: "signet-demo",
    callback: "io.github.tommyonew.signet:/callback"))

// `browser` is SwiftUI’s `@Environment(\.webAuthenticationSession)`.
let session = try await client.signIn(with: browser)
// session.user is the server’s name for the user.
```

- **The page** opens in the system’s browser, `ASWebAuthenticationSession`, so the app never sees the password. It shares no cookies with Safari, so each sign-in asks for the password again.
- **Each sign-in has new secret values:** a PKCE key with `S256`, a `state` and a `nonce`, with 256 random bits each.
- **An answer counts only if its `state` is the one of this sign-in.** The library checks that before it uses anything else in the answer, and otherwise sends nothing to the server.
- **The ID token says who signed in, and the library checks it first.** It must be signed with ES256 by a key that the server publishes, and made by this server, for this app and for this sign-in, by its `nonce`. Its times must be right, and the two clocks may differ by 60 seconds. The library never takes the way of checking from the token.
- **Codes and tokens** go to the server over `https` only, and never follow it to another address. A session, a token or an error never shows them when it is printed.

## The attacks

Each attack is made twice in the same way: on the library as it ships, which must refuse it, and on a weakened version, where it must succeed. Without that second run, the first one would prove nothing.

| Drill | Attack | What refuses it | The weakened version |
| --- | --- | --- | --- |
| D2 | Sends an ID token that is unsigned, signed by another key, or meant for another app | The checks of the ID token | Takes the user’s name from the token without a check |
| D3 | Replays an old sign-in answer: an old code, and an old ID token | Its `state`, and the `nonce` in the token, belong to another sign-in | Uses the same secret values in every sign-in |

The attacks run in a separate drill build of the demo app, made with the release settings. They fill in the server’s page themselves, so no browser opens. The app’s own tests sign in through the real one. The weakened versions live in `Sources/SignetDrills`, and the normal app doesn’t contain them. The other six attacks aren’t built yet.

## What is where

| Folder | What it holds |
| --- | --- |
| `Sources/SignetDomain` | The rules of sign-in, without network, Keychain or screen |
| `Sources/SignetData` | The network, and later the Keychain and the readings from the phone |
| `Sources/SignetKit` | What an app imports |
| `Sources/SignetDrills` | The attacks and the weakened versions, for the drill build only |
| `Tests` | The library’s tests |
| `App` | The demo app and its tests |
| `Server` | The test server and its tests |
| `scripts` | What `make` runs |

The library, the app and the server use no third-party packages.

## The test server

It is a small Swift program for tests and the demo. It must never face the internet.

- **Users:** they are made up: `ayu` with the password `made-up-1`, and `bima` with `made-up-2`.
- **Apps:** it knows the demo app and one made-up neighbour. D2 needs a real token that is meant for somebody else.
- **Codes:** a sign-in gives a code that works once, within 60 seconds, and only for the app that asked for it, with the right PKCE verifier. The app swaps it for an ID token signed with ES256, an access token and a refresh token.
- **Reach:** it listens on `127.0.0.1` only. The flag `--lan` opens it to the local network.
- **Keys:** `make setup` makes a test authority and a certificate for `localhost` on your Mac. They last 90 days, stay in `certs` and are never committed. The authority’s own key is thrown away at once. The server keeps its TLS key in memory, not in your login Keychain, and it makes a new signing key each time it starts.
- **Log:** one line for each request, with the address and the result, and never a code or a token.

## What was tested, and on what

- Built with Xcode 27.3 (27C47) and Swift 6.4.4.
- The server and the library’s rules were tested on a Mac with macOS 26.6.2.
- The app and the drill were tested on the iPhone 17 simulator with iOS 27.3, the one version installed. The app is built for iOS 17 or later, but no earlier version was tested.
- Nothing was tested on a real iPhone.
- The GitHub Actions file, `.github/workflows/checks.yml`, has never run. It is unproven until the first push.
