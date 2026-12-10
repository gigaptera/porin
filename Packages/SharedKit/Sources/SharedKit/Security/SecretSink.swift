import Darwin
import Foundation

/// Errors thrown by `SecretSink` when atomically reading or writing secrets on disk.
public enum SecretSinkError: Error, Equatable, Sendable {
    case emptySecret
    case invalidFileName
    case parentDirectoryDoesNotExist
    case parentDirectoryIsSymlink
    case insecureParentOwnership(expectedUID: uid_t, actualUID: uid_t)
    case insecureParentPermissions(mode: mode_t)
    case targetIsNotRegularFile
    case insecureFileOwnership(expectedUID: uid_t, actualUID: uid_t)
    case insecureFilePermissions(mode: mode_t)
    case posixOpenFailed(errno: Int32)
    case writeFailed(errno: Int32)
    case readFailed(errno: Int32)
}

/// Exclusive `0600` secret file reader/writer safe against symlink, TOCTOU, and overwrite attacks.
/// Always opens the parent directory FD FIRST with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, validates
/// ownership and `0700` permissions via `fstat(dirFD)`, and performs all child `openat`/`renameat`/`unlinkat`
/// operations strictly relative to that verified FD.
public enum SecretSink {
    @discardableResult
    public static func writeNewExclusiveSecret(
        _ data: Data,
        to targetURL: URL
    ) throws -> URL {
        let directoryURL = targetURL.deletingLastPathComponent()
        let fileName = targetURL.lastPathComponent
        return try writeNewExclusiveSecret(data, inDirectory: directoryURL, fileName: fileName)
    }

    @discardableResult
    public static func writeNewExclusiveSecret(
        _ data: Data,
        inDirectory directoryURL: URL,
        fileName: String
    ) throws -> URL {
        guard !data.isEmpty else {
            throw SecretSinkError.emptySecret
        }
        try validateFileName(fileName)

        let dirFD = try openVerifiedDirectoryFD(directoryURL)
        defer { Darwin.close(dirFD) }

        let fileFD = Darwin.openat(
            dirFD,
            fileName,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
            0o600
        )
        guard fileFD >= 0 else {
            throw SecretSinkError.posixOpenFailed(errno: errno)
        }

        var writeSucceeded = false
        defer {
            Darwin.close(fileFD)
            if !writeSucceeded {
                _ = Darwin.unlinkat(dirFD, fileName, 0)
            }
        }

        try writeAllAndSync(data, toFD: fileFD)
        writeSucceeded = true
        return directoryURL.appendingPathComponent(fileName, isDirectory: false)
    }

    /// Atomically replaces `fileName` inside a verified `0700` owner-only directory via `openat` + `renameat`
    /// on the same verified `dirFD`.
    @discardableResult
    public static func writeAtomicVerifiedSecret(
        _ data: Data,
        inDirectory directoryURL: URL,
        fileName: String
    ) throws -> URL {
        guard !data.isEmpty else {
            throw SecretSinkError.emptySecret
        }
        try validateFileName(fileName)

        let dirFD = try openVerifiedDirectoryFD(directoryURL)
        defer { Darwin.close(dirFD) }

        let tmpName = ".\(fileName).tmp.\(UUID().uuidString)"
        let tmpFD = Darwin.openat(
            dirFD,
            tmpName,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
            0o600
        )
        guard tmpFD >= 0 else {
            throw SecretSinkError.posixOpenFailed(errno: errno)
        }

        var promoted = false
        var tmpFDClosed = false
        defer {
            if !tmpFDClosed {
                Darwin.close(tmpFD)
            }
            if !promoted {
                _ = Darwin.unlinkat(dirFD, tmpName, 0)
            }
        }

        try writeAllAndSync(data, toFD: tmpFD)
        Darwin.close(tmpFD)
        tmpFDClosed = true

        guard Darwin.renameat(dirFD, tmpName, dirFD, fileName) == 0 else {
            throw SecretSinkError.posixOpenFailed(errno: errno)
        }
        promoted = true
        return directoryURL.appendingPathComponent(fileName, isDirectory: false)
    }

    /// Reads an existing `0600` owner-only regular file inside a verified `0700` directory via `openat` + `fstat`.
    /// Returns `nil` if either the directory or the target file does not exist (`ENOENT`).
    public static func readVerifiedSecret(
        inDirectory directoryURL: URL,
        fileName: String
    ) throws -> Data? {
        try validateFileName(fileName)

        let dirFD: Int32
        do {
            dirFD = try openVerifiedDirectoryFD(directoryURL)
        } catch SecretSinkError.parentDirectoryDoesNotExist {
            return nil
        }
        defer { Darwin.close(dirFD) }

        let fileFD = Darwin.openat(dirFD, fileName, O_RDONLY | O_NOFOLLOW)
        if fileFD < 0 {
            let err = errno
            if err == ENOENT {
                return nil
            }
            throw SecretSinkError.posixOpenFailed(errno: err)
        }
        defer { Darwin.close(fileFD) }

        var fst = stat()
        guard Darwin.fstat(fileFD, &fst) == 0 else {
            throw SecretSinkError.posixOpenFailed(errno: errno)
        }
        guard (fst.st_mode & S_IFMT) == S_IFREG else {
            throw SecretSinkError.targetIsNotRegularFile
        }
        let currentUID = getuid()
        guard fst.st_uid == currentUID else {
            throw SecretSinkError.insecureFileOwnership(expectedUID: currentUID, actualUID: fst.st_uid)
        }
        let perms = fst.st_mode & 0o777
        guard (perms & 0o077) == 0 else {
            throw SecretSinkError.insecureFilePermissions(mode: perms)
        }

        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fileFD, &buffer, buffer.count)
            if n > 0 {
                result.append(contentsOf: buffer[0..<n])
            } else if n == 0 {
                return result
            } else if errno == EINTR {
                continue
            } else {
                throw SecretSinkError.readFailed(errno: errno)
            }
        }
    }

    /// Opens `directoryURL` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` FIRST and validates metadata via `fstat`.
    internal static func openVerifiedDirectoryFD(_ directoryURL: URL) throws -> Int32 {
        var dirPath = directoryURL.path
        while dirPath.count > 1 && dirPath.hasSuffix("/") {
            dirPath.removeLast()
        }

        let dirFD = Darwin.open(dirPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if dirFD < 0 {
            let err = errno
            switch err {
            case ELOOP:
                throw SecretSinkError.parentDirectoryIsSymlink
            case ENOTDIR:
                var lst = stat()
                if Darwin.lstat(dirPath, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFLNK {
                    throw SecretSinkError.parentDirectoryIsSymlink
                }
                throw SecretSinkError.parentDirectoryDoesNotExist
            case ENOENT:
                throw SecretSinkError.parentDirectoryDoesNotExist
            default:
                throw SecretSinkError.posixOpenFailed(errno: err)
            }
        }

        var st = stat()
        guard Darwin.fstat(dirFD, &st) == 0 else {
            let err = errno
            Darwin.close(dirFD)
            throw SecretSinkError.posixOpenFailed(errno: err)
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            Darwin.close(dirFD)
            throw SecretSinkError.parentDirectoryDoesNotExist
        }
        let currentUID = getuid()
        guard st.st_uid == currentUID else {
            Darwin.close(dirFD)
            throw SecretSinkError.insecureParentOwnership(expectedUID: currentUID, actualUID: st.st_uid)
        }
        let perms = st.st_mode & 0o777
        guard (perms & 0o077) == 0 else {
            Darwin.close(dirFD)
            throw SecretSinkError.insecureParentPermissions(mode: perms)
        }

        return dirFD
    }

    private static func validateFileName(_ fileName: String) throws {
        guard !fileName.isEmpty,
              fileName != ".",
              fileName != "..",
              !fileName.contains("/"),
              !fileName.contains("\0")
        else {
            throw SecretSinkError.invalidFileName
        }
    }

    private static func writeAllAndSync(_ data: Data, toFD fileFD: Int32) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var remaining = rawBuffer.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.write(fileFD, baseAddress.advanced(by: offset), remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw SecretSinkError.writeFailed(errno: errno)
                }
                remaining -= written
                offset += written
            }
        }

        guard Darwin.fsync(fileFD) == 0 else {
            throw SecretSinkError.writeFailed(errno: errno)
        }
    }
}
