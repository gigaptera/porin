import Darwin
import Foundation
import SharedKit

struct PorinCLI {
    static let version = "0.1.1"

    static func main() {
        Darwin.signal(SIGPIPE, SIG_IGN)
        let args = Array(CommandLine.arguments.dropFirst())
        if let first = args.first, first == "--version" || first == "-v" {
            print("porin \(version)")
            exit(0)
        }
        guard let command = args.first, command != "--help", command != "-h" else {
            printUsage()
            exit(0)
        }

        let rest = Array(args.dropFirst())
        let isSSH = ProcessInfo.processInfo.environment["SSH_CONNECTION"] != nil

        let request: IPCRequest
        do {
            request = try CLIArgumentParser.parse(command: command, args: rest, isSSH: isSSH)
        } catch let err as CLIParseError {
            emitError(status: err.statusCode, message: err.message, exitCode: 1)
        } catch {
            emitError(status: "badArguments", message: error.localizedDescription, exitCode: 1)
        }

        do {
            let response = try sendIPC(request)
            printJSON(response)
            exit(response.ok ? 0 : 1)
        } catch let err as CLIError {
            emitError(status: err.status, message: err.message, exitCode: err.exitCode)
        } catch {
            emitError(status: "error", message: error.localizedDescription, exitCode: 1)
        }
    }

    private struct CLIError: Error {
        let status: String
        let message: String
        let exitCode: Int32
    }

    private static func sendIPC(_ request: IPCRequest) throws -> IPCResponse {
        let socketURL = ControlSocketEndpoint.defaultSocketURL()
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw CLIError(status: "socketError", message: "Failed to create AF_UNIX socket", exitCode: 1)
        }
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        defer { Darwin.close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketURL.path.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            throw CLIError(status: "invalidSocketPath", message: "Socket path too long", exitCode: 1)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
            rawPtr.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) })
        }

        let connectRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRes == 0 else {
            throw CLIError(
                status: "hostNotReady",
                message: "porin.app is not running or GUI session is not unlocked",
                exitCode: 2
            )
        }

        var payload = try JSONEncoder().encode(request)
        payload.append(0x0A)
        try payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let w = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                if w > 0 {
                    offset += w
                } else if w < 0 && errno == EINTR {
                    continue
                } else {
                    throw CLIError(status: "ipcWriteFailed", message: "Failed to send IPC command", exitCode: 1)
                }
            }
        }

        var responseData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n > 0 {
                responseData.append(contentsOf: buf[0..<n])
                if responseData.contains(0x0A) { break }
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw CLIError(status: "ipcReadFailed", message: "Failed to read IPC response", exitCode: 1)
            }
        }

        let line = responseData.split(separator: 0x0A, maxSplits: 1, omittingEmptySubsequences: true).first ?? responseData
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(IPCResponse.self, from: Data(line))
    }

    private static func printJSON(_ response: IPCResponse) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(response), let str = String(data: data, encoding: .utf8) {
            print(str)
        }
    }

    private static func emitError(status: String, message: String, exitCode: Int32) -> Never {
        printJSON(IPCResponse(ok: false, status: status, error: message))
        exit(exitCode)
    }

    private static func printUsage() {
        print("""
        porin - harness-agnostic remote browser & localhost handoff CLI

        Usage:
          porin pair [--relay <host>] [--name <macName>]
          porin link <url> [--title <t>] [--code <c>] [--note <n>] [--companion-port <p>] [--push]
          porin open <url> [--title <t>] [--code <c>] [--note <n>] [--companion-port <p>] [--wait] [--timeout <s>] [--async]
          porin wait <requestId> [--timeout <s>]
          porin ports
          porin status
          porin --version
        """)
    }
}

PorinCLI.main()
