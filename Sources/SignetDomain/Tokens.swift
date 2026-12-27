/// What the server gave for a code.
package struct Tokens: Sendable, Hidden {
    package let access: String
    package let refresh: String
    package let id: String

    package init(access: String, refresh: String, id: String) {
        self.access = access
        self.refresh = refresh
        self.id = id
    }
}
