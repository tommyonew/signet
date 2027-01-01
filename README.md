# Signet

[![Checks](https://github.com/tommyonew/signet/actions/workflows/checks.yml/badge.svg)](https://github.com/tommyonew/signet/actions/workflows/checks.yml)

Signet is a small iOS sign-in library with a demo app. It proves its security by attacking itself: `make drill` runs eight drills with twelve attacks and shows that each attack is refused.

**Where it stands:** the demo app signs a user in on the page of a test server and keeps the sign-in behind Face ID or Touch ID. A stored sign-in opens with new tokens from the server. The library talks only to a server whose key it knows. It tells the server what it saw on the phone, and the server decides what the phone may do. All twelve attacks are refused: those of D1 to D7 on the simulator, and the one of D8 in the build for an iPhone. D5 and D7 also passed on a real iPhone.

## Try it

You need a Mac with Xcode and an iPhone 17 simulator. For another simulator, add `SIMULATOR="iPhone Air"`.

```sh
make test
```

It makes the test certificates, builds the app, starts it on the simulator and runs every test. Each step has a time limit, and the logs are in `build`. The simulator stays on for the next run; `make simulator-off` shuts it down.

```sh
make drill
```

It attacks the library in the same simulator and shows what happened. At the end it runs `make audit`, which searches the finished app for the names of the device checks. That part needs no simulator. The command fails if one attack isn’t refused, if a control doesn’t succeed, or if an attack is missing.

**To make the attacks by hand,** run `make drill` once, so that the simulator trusts the test server. Then run `make drill-server`, open `App/Signet.xcodeproj` and start the scheme `SignetDrill` on that simulator. The tab “Drills” lists all eight drills. A tap runs one, and “Run all” runs D1 to D6 one after another. Each row then says what happened to the attack and to its control. D7 and D8 run only from the Mac, and their rows name the command. The servers stop after an hour. If a row says “Proves nothing”, look first whether `make drill-server` still runs them.

`make server` starts the test server at `https://localhost:8443` until you press Ctrl-C. Stop it, and `make drill-server` too, before `make test` or `make drill`, because they start their own.

**Your simulator will trust one more certificate authority:** both commands add the test authority from `certs`. `make setup` throws that authority’s key away, so nobody can sign anything else with it. Your Mac doesn’t trust it.

## Sign in from an app

```swift
import SignetKit

let client = SignetClient(settings: SignInSettings(
    issuer: "https://localhost:8443",
    clientID: "signet-demo",
    callback: "io.github.tommyonew.signet:/callback",
    pins: ["<the pin of the server’s key>", "<the pin of its backup key>"]))

// `browser` is SwiftUI’s `@Environment(\.webAuthenticationSession)`.
let session = try await client.signIn(with: browser)
// session.user is the server’s name for the user.

// For each request to your own server, with the access token and a report about the phone:
let answer = try await session.send(request)
// answer.status and answer.body are the server’s. Or take only the token:
let token = try await session.accessToken()

// In a later start of the app:
if await client.hasStoredSignIn {
    let session = try await client.unlock(reason: "Opens your saved sign-in.")
}
try await client.signOut()
```

- **The page** opens in the system’s browser, `ASWebAuthenticationSession`, so the app never sees the password. It shares no cookies with Safari, so each sign-in asks for the password again.
- **Each sign-in has new secret values:** a PKCE key with `S256`, a `state` and a `nonce`, with 256 random bits each.
- **An answer counts only if its `state` is the one of this sign-in.** The library checks that before it uses anything else in the answer, and otherwise sends nothing to the server.
- **The ID token says who signed in, and the library checks it first.** It must be signed with ES256 by a key that the server publishes, and made by this server, for this app and for this sign-in, by its `nonce`. Its times must be right, and the two clocks may differ by 60 seconds. The library never takes the way of checking from the token.
- **The library sends nothing to a server whose key it doesn’t know.** First the phone checks the server’s certificate as always. Then the key in it must be one of the `pins`, or the call fails with `untrustedServer`, and the session stays as it is. This protects the library’s own requests. It can’t protect the sign-in page, because that opens in the system’s browser, which checks only the certificate. So a wrong server may get the password there before the library refuses it. Then `signIn` fails with `untrustedServerAtSignIn`, and your app should tell the user to change the password. The library notices this only when it talks to that server itself. If the wrong server keeps the password and then breaks off, `signIn` fails like any other failed sign-in.
- **There are always two pins or more:** the key in use, and a backup key whose private half the server keeps apart. With fewer, nobody can sign in. When the server changes to the backup key, the app goes on, and its next version brings a new backup. A pin is the Base64 SHA-256 of a P-256 public key in DER; `scripts/setup` shows how OpenSSL makes one.
- **Codes and tokens** go to the server over `https` only, and never follow it to another address. A session, a token or an error never shows them when it is printed.
- **Only the refresh token is stored,** in the Keychain. A sign-in stores it only after the ID token was checked. It opens only for a face or finger that was enrolled when the user signed in. It needs a passcode, and it never moves to another phone. If the phone can’t lock it like that, nothing is stored: the user is signed in, and `session.isKept` is false.
- **Use one client for each server,** and keep it for as long as the app runs. It has one session at a time. Sign-ins, sign-outs and unlocks take turns, and a new sign-in or a sign-out ends the session before it.
- **The access token stays in memory.** `accessToken()` gives the one that the app has, and fetches a new one when less than 30 seconds of its life are left, counted from the moment the app asked for it. Ten calls at once send one request.
- **Each refresh token works once.** A refresh gives new tokens, and so does `unlock` unless the session is still running. The new refresh token takes the place of the stored one at once, because the old one is spent. If the stored one is gone, because a face or finger was added or the user has signed out, nothing is stored and the session ends. If the phone can’t store the new one, the session goes on, but the next start of the app needs a new sign-in.
- **A session ends for good** when the server refuses its refresh token, or when a new ID token is wrong or names another user. The stored sign-in is deleted, and the user signs in again. If the server can’t be reached, the session goes on, and the next call tries again. But if only the server’s answer got lost, the app is left with a spent token, and the next refresh ends the session.
- **A sign-out works on the phone only.** It deletes the stored sign-in and drops the tokens. The server isn’t told, so a stolen copy of the newest refresh token would still work there.
- **`session.send` tells the server what the library saw on the phone.** It looks for four signs: files of known jailbreak tools, a write outside the app’s sandbox, libraries that a known tool put into the app, and a debugger. The header is `Signet-Device: files=no; sandbox=no; libraries=no; debugger=no`. The library decides nothing. Your server does, and it should treat a missing report as the worst one.
- **Three answers of the server are errors.** With status 401 and `{"error":"insufficient_user_authentication"}`, the name from RFC 9470, the session ends and `send` throws `newSignInNeeded`. With 403 and `{"error":"device_refused"}`, it throws `deviceRefused` and the session goes on. With 401 and `{"error":"invalid_token"}`, it fetches one new access token and asks again. If the server refuses that one too, `send` throws `refusedByServer`. Every other answer goes to your app.
- **The access token goes to one server only.** `send` refuses an address with another scheme, host or port than the `issuer`.
- **A report can lie.** Apple says that [an app can’t check itself reliably](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity), because a changed app can fake the result. The signs catch a jailbroken phone or a curious user, not an attacker who changes the app to send a clean report. In a debug build the library never reports a debugger, or nobody could work on the app. An iPhone app that runs on a Mac sees the Mac’s files, so it would probably look jailbroken there.
- **For Face ID,** your app’s `Info.plist` must say why it asks, under `NSFaceIDUsageDescription`.

## The attacks

Each attack is made twice in the same way: on the library as it ships, which must refuse it, and on a weakened version, where it must succeed. Without that second run, the first one would prove nothing.

| Drill | Attack | What refuses it | The weakened version |
| --- | --- | --- | --- |
| D1 | Swaps the server’s certificate for one the phone also trusts | The key in it isn’t one of the two pins. The app’s refresh token still works afterwards, so it was never sent | Checks only what the phone checks |
| D2 | Sends an ID token that is unsigned, signed by another key, or meant for another app | The checks of the ID token, and nothing is stored | Takes the user’s name from the token without a check |
| D3 | Replays an old sign-in answer: an old code, and an old ID token | Its `state`, and the `nonce` in the token, belong to another sign-in | Uses the same secret values in every sign-in |
| D4 | Uses a stolen refresh token after the app has used it | The server, which ends the whole session for the thief and the app | A second server that accepts spent tokens |
| D5 | Adds a new face to the phone and opens the stored sign-in with it | The lock of the stored token, which takes only the faces that were enrolled at the sign-in | Uses a lock that takes every enrolled face |
| D6 | Uses the app with signs of a jailbreak, and once more with the report left out | The server, which doesn’t do the sensitive action. The same session could do it before the change | A second server that ignores the reports |
| D7 | Attaches a debugger to the running app | The server, which ends the session and wants a new sign-in. The refresh token that a debugger could read is worthless then. Without the debugger, the same session could do the sensitive action | A second server that ignores the reports |
| D8 | Searches the finished app for the names of the device checks | A step before the compiler, which scrambles them, so none of them is found | The same app without that step and with its symbols |

### The drills in plain words

Ayu uses the demo app, and Bima is another user of the same server. An attacker wants to get into Ayu’s session, or to put Ayu into the wrong one.

- **D1, the false server.** Somebody on the network leads the app to a server of their own. Its certificate is good enough for the phone, so the phone’s own check lets it pass. There the attacker waits for Ayu’s refresh token, the secret that gets new tokens, because whoever has it has the session. But the library also knows the keys of the right server, its “pins”. It doesn’t find one of them in the certificate, and ends the connection before it sends the token.
- **D2, the forged name tag.** After a sign-in, the server sends an ID token: a signed note that says who the user is. The attacker swaps it for one that names Bima. One forgery has no signature, one is signed with the attacker’s own key, and one is real but was made for another app. If the app took any of them, anybody could sign in as anybody. The library checks who signed the note and for which app, and stores nothing.
- **D3, the old answer.** The attacker signs in as Bima, keeps the server’s answer, and later sends it into Ayu’s sign-in. Ayu would then work in the attacker’s account without knowing it. So the library puts new random values into every sign-in, `state` and `nonce`, and takes only an answer that brings them back.
- **D4, the copied token.** Somebody has copied Ayu’s refresh token and uses it after the app has. Each of these tokens works only once, so a second use is a sign that two people hold it. The server can’t tell which of them is the thief, and ends the session for both. Ayu signs in again, and the thief has nothing.
- **D5, the added face.** Somebody who knows the phone’s passcode adds their own face and opens the app. The library stored the sign-in under a lock that takes only the faces that were enrolled then. When a face is added, the phone gives the stored sign-in to nobody any more, and Ayu signs in again.
- **D6, the changed phone.** On a jailbroken phone, other programs can reach what iOS normally keeps apart. The library looks for signs of that and reports them, and the server decides. Here it refuses the sensitive action, which stands for a transfer of money. Leaving the report out doesn’t help, because the server takes that for the worst report. But nobody can stop an app that was changed to send a clean report, so these checks make an attack harder and not impossible.
- **D7, the debugger.** Whoever attaches a debugger to the running app can read its memory, with the tokens in it. The library sees the debugger and reports it with the next request that the app sends. The server then ends the session, so the refresh token that was read is worthless.
- **D8, the search.** Whoever wants to switch off the checks of D6 and D7 first has to find them in the app. Their names are scrambled before the app is built, so a search for them finds nothing. That too only costs an attacker time.

**How to read a result:** this is what `make drill` prints for D4.

```text
D4  Uses a stolen refresh token after the app has used it
    a spent refresh token: refused, the server ended the whole session
        control, on a server that accepts spent tokens: the attack succeeds
```

The second line is the attack with every defence on. The third is the same attack with the defence off. Only both together are a pass: if the control were refused too, something else would have stopped the attack, and the drill would say nothing about the defence.

### How they run

D1 to D7 run in a separate drill build of the demo app, made with the release settings. They fill in the server’s page themselves, so no browser opens. D8 searches the normal app. The app’s own tests sign in through the real one. The weakened versions of the library live in `Sources/SignetDrills`, and the normal app doesn’t contain them; `make audit` checks that. For D4, D6 and D7, `make drill` starts a second test server on port 8444 with those defences off. For D1, the first server also answers on port 8445, with a certificate that the app has no pin for. One of the app’s own tests signs in there too, and checks that the app tells the user to change the password.

**D6 uses made-up signs.** An app on the simulator is a process of the Mac and sees the Mac’s files, so real readings would always look like a jailbreak. There, the library’s readings for files, the sandbox and libraries are always clean, and D6 replaces them with bad ones. The debugger in D7 is real: `make drill` attaches `lldb` to the app. That needs the Mac’s developer mode; `DevToolsSecurity -status` shows it.

**D8 needs an app that is built from scrambled sources.** Whoever wants to switch the device checks off first looks for them, and the names help. A Swift app holds the names of its types even when its symbols are stripped. So `scripts/scramble` copies the sources to `build/scrambled` and changes the words in `audit/protected-words.txt` there, before the compiler reads them:

- The names of the checks’ types and functions get random ones.
- The paths and names that the checks look for are covered, and the app uncovers them when it first needs them.
- The release build also strips its symbols.

`make audit` builds that copy for an iPhone, unsigned, and searches the app and its debug symbols for every word. It also runs the library’s tests on the copy, because a path that comes out wrong would switch a check off without a sound.

**A change to the device checks stops this step until somebody renews a fingerprint.** `DeviceReport.swift` and `DeviceReadings.swift` hold the checks, and `audit/fingerprints.txt` holds the SHA-256 fingerprint of each file. After any change to one of them, even in a comment, `scripts/scramble` and `make audit` fail. Whoever made the change then looks for new names and texts, and puts each one into `audit/protected-words.txt` or `audit/known-words.txt`. As soon as the lists are complete, the message shows the command that renews the fingerprints.

**Nothing proves that this person looked well.** The step also stops at each word in these files that it finds on neither list. That is only a help: it doesn’t read Swift as the compiler does, so it can miss a word. A new name or text that nobody puts on the list of protected words can still be read in the app.

**Other files are held to less.** The other Swift files of the library and the app may use the checks only in the ways that `audit/known-uses.txt` lists, and any other mention of a protected word stops the step. Only the drills and the tests may do more, because they never ship. The step can’t see a check that somebody writes in another file without those words, or with only the listed uses, so a new check belongs in the two files above.

**To ship an app like this, build it from the copy.** `scripts/scramble build/scrambled` makes it, and the project in `build/scrambled/App` is the one to build for a release. The project in `App` itself, and the package that another app imports, are not scrambled. It is no protection against a patient reader: the header `Signet-Device` and the words in it, the names of the library’s errors, such as `deviceRefused`, the app’s own messages, and the calls to the system, such as `sysctl`, can still be read. The random names stand out too, so they show that something is hidden. No secret is ever in the app.

**D5 needs a real iPhone.** The simulator’s Keychain opens every item without asking for a face. So in `make drill`, a small model plays the phone. It shows that the library asks for the right lock and copes with the refusal, not that the phone obeys. For the real thing, connect one iPhone with Face ID and developer mode:

```sh
TEAM=<your team id> scripts/drill-iphone save
# Add a face: Settings, Face ID & Passcode, Set Up an Alternate Appearance
scripts/drill-iphone open
```

**D7 needs a real iPhone too,** because only there all four readings are real. Connect the iPhone as for D5, unlock it, and run this. Nobody has to do anything on the phone:

```sh
TEAM=<your team id> scripts/drill-iphone debugger
```

It builds the drill app, starts it and attaches `lldb`. The library must report no sign at first, and then the debugger. The phone can’t reach the test server, so this shows the report and not the server’s answer to it. `make test` checks this part without a phone: that the script finds the app’s request in the log, and what it tells the debugger.

If Xcode says that the app id belongs to another team, change `PRODUCT_BUNDLE_IDENTIFIER` in the project and `app` in the script to one of your own. D5 stores a made-up text in the phone’s own Keychain, because the phone can’t reach the test server. Other apps that depend on Face ID may ask for a new sign-in afterwards.

## What is where

| Folder | What it holds |
| --- | --- |
| `Sources/SignetDomain` | The rules of sign-in, without network, Keychain or screen |
| `Sources/SignetData` | The network, the Keychain and the readings from the phone |
| `Sources/SignetKit` | What an app imports |
| `Sources/SignetDrills` | The attacks and the weakened versions, for the drill build only |
| `Tests` | The library’s tests |
| `audit` | The words that a finished app must not contain, the other words of the device checks, how other files use them, and the fingerprints of the files with the checks |
| `App` | The demo app, the project with its drill build, and the tests of both |
| `Server` | The test server and its tests |
| `scripts` | What `make` runs, and `drill-iphone` for D5 and D7 on a real iPhone |

The library, the app and the server use no third-party packages.

## The test server

It is a small Swift program for tests and the demo. It must never face the internet.

- **Users:** they are made up: `ayu` with the password `made-up-1`, and `bima` with `made-up-2`.
- **Apps:** it knows the demo app and one made-up neighbour. D2 needs a real token that is meant for somebody else.
- **Codes:** a sign-in gives a code that works once, within 60 seconds, and only for the app that asked for it, with the right PKCE verifier. The app swaps it for an ID token signed with ES256, an access token and a refresh token.
- **Refresh tokens:** each one works once, only for the app that signed in, and gives new tokens. If a spent one comes back, two people hold it, so the server ends the whole session. The flag `--accept-spent-tokens` switches that off, for the control of D4 only. A refresh token that is never used again stays good until the server stops.
- **Access tokens:** each one is good for 300 seconds, or until its session ends.
- **The sensitive action:** `POST /transfer` moves no money. It needs an access token and a report about the phone. With a clean report the server does it. With a sign of a jailbreak it refuses. With only a debugger it ends the session and wants a new sign-in, because somebody may have read the tokens. A report that is missing or unreadable counts as the worst one. The flag `--ignore-device-reports` switches that off, for the controls of D6 and D7 only.
- **Reach:** it listens on `127.0.0.1` only. The flag `--lan` opens it to the local network.
- **Keys:** `make setup` makes a test authority and three certificates for `localhost` on your Mac: one for the key in use, one for the backup key, and one for D1. It writes the pins of the first two into `certs`, and the app’s build puts them into its `Info.plist`. The files last 90 days, stay in `certs` and are never committed. The authority’s own key is thrown away at once. The server keeps its TLS key in memory, not in your login Keychain, and it makes a new signing key each time it starts.
- **Log:** one line for each request, with the address and the result, and never a code or a token.

## What was tested, and on what

- Built with Xcode 27.3 (27C47) and Swift 6.4.4.
- The server and the library’s rules were tested on a Mac with macOS 26.6.2.
- The app and the drill were tested on the iPhone 17 simulator with iOS 27.3, the one version installed. The app is built for iOS 17 or later, but no earlier version was tested.
- The drill list was tested in a debug build on that simulator: a tap on D2, and “Run all”. `make drill` doesn’t use the list. It makes the same attacks in the release build.
- The Keychain’s lock can’t be tested on the simulator, which doesn’t have one. The app’s own test there shows only that a sign-in is stored, found after a restart, opened with new tokens and deleted.
- D8 was tested on a release build for an iPhone, unsigned and never installed. D1 to D7 ran in a scrambled and stripped build too, but for the simulator.
- D1, D4, D6 and D7 were tested against the test server on the same Mac, with the app on the simulator. The signs in D6 are made up. The debugger in D7 is real.
- D7 also passed on a real iPhone, an iPhone 11 with iOS 27.3.1, in the scrambled release build. All four readings ran there. Without a debugger they reported no sign, and with `lldb` attached only the debugger. This shows the report, not the server’s answer to it.
- **The readings for files, the sandbox and libraries have never seen a jailbroken phone.** On that iPhone they raised no false alarm, and that is all that is shown. A test on the Mac checks which names of libraries count as a known tool’s.
- D5 also passed on a real iPhone, the same iPhone 11, in the scrambled release build. Two test items were stored with one enrolled face, and both opened with it. After a second face was added, the library’s item was gone, and the control still opened with a face. A new item was then stored and opened. This shows the lock in the phone’s own Keychain with a made-up text, not a sign-in with the server. On an earlier try, the control had stayed closed for a reason that isn’t known, so that try proved nothing. The drill asked for a face only once then, and it asks up to three times now.
- Nothing else was tested on a real iPhone. The sign-in and the refresh were not.
- GitHub Actions runs `make test` after every push, and then `make drill` if that passed, on one of GitHub’s Macs with Xcode 27.3 and its newest iPhone 17 simulator. The badge at the top shows how the last run on `main` ended. The very first run stopped before any test: that Mac also has an iOS for the iPhone Duo only, and `scripts/simulator-id` couldn’t read its name.

## Security

If you find a hole, please report it in private. [SECURITY.md](SECURITY.md) says how.

## Licence

MIT. The text is in [LICENSE](LICENSE).
