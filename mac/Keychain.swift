import Foundation
import Security

private let oldService = "com.ftpsurucu.password"
private let service = "com.ftpsurucu.password.v2"

private struct KeychainFailure: Error {
    let status: OSStatus
}

private func check(_ status: OSStatus) throws {
    guard status == errSecSuccess else { throw KeychainFailure(status: status) }
}

private struct PasswordStore {
    let account: String
    let keychain: SecKeychain?

    func find(_ service: String, read: Bool = false) throws -> (SecKeychainItem, Data)? {
        var item: SecKeychainItem?
        var length: UInt32 = 0
        var data: UnsafeMutableRawPointer?
        let status: OSStatus
        if read {
            status = SecKeychainFindGenericPassword(keychain, UInt32(service.utf8.count), service,
                                                    UInt32(account.utf8.count), account, &length, &data, &item)
        } else {
            status = SecKeychainFindGenericPassword(keychain, UInt32(service.utf8.count), service,
                                                    UInt32(account.utf8.count), account, nil, nil, &item)
        }
        defer {
            if let data { SecKeychainItemFreeContent(nil, data) }
        }
        if status == errSecItemNotFound { return nil }
        try check(status)
        guard let item else { throw KeychainFailure(status: errSecInternalComponent) }
        let value = data.map { Data(bytes: $0, count: Int(length)) } ?? Data()
        return (item, value)
    }

    func save(_ password: Data) throws {
        // An empty trusted list starts with no application authorized to read this item.
        if let (existing, _) = try find(service) {
            try withPasswordBytes(password) { length, bytes in
                try check(SecKeychainItemModifyAttributesAndData(existing, nil, length, bytes))
            }
            return
        }
        var access: SecAccess?
        try check(SecAccessCreate("FTP Sürücü" as CFString, [] as CFArray, &access))
        guard let access else { throw KeychainFailure(status: errSecInternalComponent) }
        var attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccess as String: access,
            kSecValueData as String: password
        ]
        if let keychain { attributes[kSecUseKeychain as String] = keychain }
        try check(SecItemAdd(attributes as CFDictionary, nil))
    }

    func migrate(legacyPassword: Data? = nil) throws {
        guard let (legacy, _) = try find(oldService) else { return }
        if try find(service) == nil {
            guard let password = try legacyPassword ?? find(oldService, read: true)?.1 else { return }
            try save(password)
        }
        try check(SecKeychainItemDelete(legacy))
    }

    func delete(_ service: String) throws {
        if let (item, _) = try find(service) {
            try check(SecKeychainItemDelete(item))
        }
    }
}

private func withPasswordBytes(_ password: Data, _ body: (UInt32, UnsafeRawPointer) throws -> Void) throws {
    // The legacy API treats a null data pointer as "leave the password unchanged."
    var sentinel: UInt8 = 0
    try withUnsafePointer(to: &sentinel) { fallback in
        try password.withUnsafeBytes { buffer in
            try body(UInt32(buffer.count), buffer.baseAddress ?? UnsafeRawPointer(fallback))
        }
    }
}

private func run() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 3, !arguments[2].isEmpty else { throw KeychainFailure(status: errSecParam) }
    var keychain: SecKeychain?
    if let path = ProcessInfo.processInfo.environment["FTPSURUCU_KEYCHAIN"] {
        try check(SecKeychainOpen(path, &keychain))
    }
    let store = PasswordStore(account: arguments[2], keychain: keychain)
    switch arguments[1] {
    case "get":
        try store.migrate()
        guard let value = try store.find(service, read: true)?.1 else {
            throw KeychainFailure(status: errSecItemNotFound)
        }
        FileHandle.standardOutput.write(value)
    case "set":
        try store.save(FileHandle.standardInput.readDataToEndOfFile())
        try store.delete(oldService)
    case "delete":
        try store.delete(oldService)
        try store.delete(service)
    case "migrate":
        try check(SecKeychainSetUserInteractionAllowed(false))
        try store.migrate()
    case "migrate-legacy":
        try check(SecKeychainSetUserInteractionAllowed(false))
        try store.migrate(legacyPassword: FileHandle.standardInput.readDataToEndOfFile())
    default:
        throw KeychainFailure(status: errSecParam)
    }
}

do {
    try run()
} catch let failure as KeychainFailure {
    let message = SecCopyErrorMessageString(failure.status, nil) as String? ?? "Anahtar Zinciri hatası"
    FileHandle.standardError.write(Data("\(message) (\(failure.status))\n".utf8))
    switch failure.status {
    case errSecItemNotFound: exit(2)
    case errSecAuthFailed, errSecInteractionNotAllowed: exit(3)
    default: exit(1)
    }
}
