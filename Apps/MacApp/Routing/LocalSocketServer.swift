import Darwin
import Dispatch
import Foundation
import SharedKit

/// Hardened Unix domain socket server (`0700` parent dir, `0600` socket, `getpeereid` UID check).
public final class LocalSocketServer: @unchecked Sendable {
    public typealias RequestHandler = @Sendable (IPCRequest) async -> IPCResponse

    private let socketURL: URL
    private let maxLineBytes = 65_536
    private let queue = DispatchQueue(label: "com.gigaptera.porin.ipc")
    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private let handler: RequestHandler

    public init(
        socketURL: URL = ControlSocketEndpoint.defaultSocketURL(),
        handler: @escaping RequestHandler
    ) {
        self.socketURL = socketURL
        self.handler = handler
    }

    deinit {
        stop()
    }

    public func start() throws {
        let dirURL = socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dirURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        _ = chmod(dirURL.path, 0o700)
        _ = unlink(socketURL.path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw LoopbackProxyError.socketCreateFailed(errno: errno)
        }
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketURL.path.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            Darwin.close(fd)
            throw SecretSinkError.invalidFileName
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
            rawPtr.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) })
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.socketBindFailed(port: 0, isIPv6: false, errno: err)
        }
        _ = chmod(socketURL.path, 0o600)

        guard Darwin.listen(fd, 32) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw LoopbackProxyError.socketListenFailed(port: 0, errno: err)
        }

        self.listenFD = fd
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let reqHandler = self.handler
        let limit = self.maxLineBytes
        source.setEventHandler {
            while true {
                let clientFD = Darwin.accept(fd, nil, nil)
                if clientFD < 0 {
                    if errno == EINTR { continue }
                    break
                }
                Self.handleClient(clientFD: clientFD, maxLineBytes: limit, handler: reqHandler)
            }
        }
        self.acceptSource = source
        source.resume()
    }

    public func stop() {
        acceptSource?.cancel()
        acceptSource = nil
        if listenFD >= 0 {
            Darwin.close(listenFD)
            listenFD = -1
        }
        _ = unlink(socketURL.path)
    }

    private static func handleClient(
        clientFD: Int32,
        maxLineBytes: Int,
        handler: @escaping RequestHandler
    ) {
        var peerUID: uid_t = uid_t.max
        var peerGID: gid_t = gid_t.max
        guard Darwin.getpeereid(clientFD, &peerUID, &peerGID) == 0, peerUID == Darwin.getuid() else {
            Darwin.close(clientFD)
            return
        }

        var one: Int32 = 1
        _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        let cFlags = Darwin.fcntl(clientFD, F_GETFL, 0)
        if cFlags >= 0 {
            _ = Darwin.fcntl(clientFD, F_SETFL, cFlags & ~O_NONBLOCK)
        }
        var rcvTimeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = withUnsafePointer(to: &rcvTimeout) { ptr in
            Darwin.setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }

        Task.detached {
            defer { Darwin.close(clientFD) }
            var buffer = Data()
            var chunk = [UInt8](repeating: 0, count: 4096)
            while buffer.count < maxLineBytes {
                let n = Darwin.read(clientFD, &chunk, chunk.count)
                if n > 0 {
                    buffer.append(contentsOf: chunk[0..<n])
                    if buffer.contains(0x0A) { break }
                } else if n == 0 {
                    break
                } else {
                    if errno == EINTR { continue }
                    return
                }
            }

            let lineData = buffer.split(separator: 0x0A, maxSplits: 1, omittingEmptySubsequences: true).first ?? buffer
            let response: IPCResponse
            do {
                let request = try JSONDecoder().decode(IPCRequest.self, from: Data(lineData))
                response = await handler(request)
            } catch {
                response = IPCResponse(ok: false, status: "badRequest", error: "Invalid IPC request JSON")
            }

            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            guard var outData = try? encoder.encode(response) else { return }
            outData.append(0x0A)
            outData.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var offset = 0
                while offset < raw.count {
                    let w = Darwin.write(clientFD, base.advanced(by: offset), raw.count - offset)
                    if w > 0 {
                        offset += w
                    } else if w < 0 && errno == EINTR {
                        continue
                    } else {
                        break
                    }
                }
            }
        }
    }
}
