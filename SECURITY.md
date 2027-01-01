# Security

**Found a hole? Please report it in private, not in a public issue:** open [Report a vulnerability](https://github.com/tommyonew/signet/security/advisories/new). You need a GitHub account, and only the people who look after this repository see the report.

## What helps

- What an attacker can do, and what they need for it: the phone in their hand, its passcode, the network, or a changed app.
- The steps to repeat it. Best is an attack in the style of `Sources/SignetDrills`, which succeeds on the library as it is.
- The commit, and the versions of iOS and Xcode.

Please send no real passwords, tokens or personal data. The test server’s made-up users are enough.

## What counts

- **The library,** in `Sources/SignetKit`, `Sources/SignetDomain` and `Sources/SignetData`: for example a forged or old answer that it takes, a token that goes to the wrong server or shows up in a log, or a stored sign-in that opens for a face that was added later.
- **The drills and scripts,** if one says “refused” although the attack gets through.
- **The test server,** if its mistake makes a drill prove less than it says. It is made for tests only and must never face the internet.

## What is known already

The [README](README.md) names these limits, so they need no report:

- An app that somebody changed can send a clean report from a jailbroken phone.
- Scrambled names slow a reader down, and don’t stop one.
- The sign-in page opens in the system’s browser, which doesn’t know the library’s pins.
- A sign-out isn’t told to the server.

## Which version

Only the newest commit on `main` gets repairs. This is a small project, so nobody can promise how fast an answer comes.
