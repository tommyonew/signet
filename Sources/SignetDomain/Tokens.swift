/// What the server gave for a code. It describes itself without its contents, so a log can't hold them by accident.
package struct Tokens: Sendable {
    package var access: String
    package var refresh: String
    package var id: String

    package init(access: String, refresh: String, id: String) {
        self.access = access
        self.refresh = refresh
        self.id = id
    }
}
