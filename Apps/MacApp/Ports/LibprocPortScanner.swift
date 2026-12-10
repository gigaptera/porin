import Darwin
import Foundation
import SharedKit

public struct PortScanResult: Sendable, Equatable {
    public let ports: [DiscoveredPort]
    public let observationScope: PortObservationScope
    public let skippedCount: Int

    public init(
        ports: [DiscoveredPort],
        observationScope: PortObservationScope = .currentUserPartial,
        skippedCount: Int
    ) {
        self.ports = ports
        self.observationScope = observationScope
        self.skippedCount = skippedCount
    }
}

/// Non-root `libproc` scanner enumerating LISTEN TCP sockets owned by the current user.
/// Gracefully skips protected / other-UID processes (`EPERM`, `ESRCH`) and reports partial scope.
public enum LibprocPortScanner {
    public static func scanLoopbackListeners() -> PortScanResult {
        let pidBufferBytes = proc_listallpids(nil, 0)
        guard pidBufferBytes > 0 else {
            return PortScanResult(ports: [], observationScope: .currentUserPartial, skippedCount: 0)
        }

        let capacity = Int(pidBufferBytes) / MemoryLayout<pid_t>.stride + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let actualBytes = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.stride))
        guard actualBytes > 0 else {
            return PortScanResult(ports: [], observationScope: .currentUserPartial, skippedCount: 0)
        }

        let pidCount = Int(actualBytes) / MemoryLayout<pid_t>.stride
        var discoveredByPort: [UInt16: DiscoveredPort] = [:]
        var skippedCount = 0

        for idx in 0..<pidCount {
            let pid = pids[idx]
            guard pid > 0 else { continue }

            let fdBytesNeeded = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            if fdBytesNeeded <= 0 {
                if errno == EPERM || errno == EACCES {
                    skippedCount += 1
                }
                continue
            }

            let fdStride = MemoryLayout<proc_fdinfo>.stride
            let fdCount = Int(fdBytesNeeded) / fdStride + 8
            var fds = [proc_fdinfo](repeating: proc_fdinfo(proc_fd: 0, proc_fdtype: 0), count: fdCount)
            let fdActualBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * fdStride))
            if fdActualBytes <= 0 {
                if errno == EPERM || errno == EACCES {
                    skippedCount += 1
                }
                continue
            }

            let actualFDCount = Int(fdActualBytes) / fdStride
            var cachedProcName: String?

            for fIdx in 0..<actualFDCount {
                let fdInfo = fds[fIdx]
                guard fdInfo.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }

                var sfd = socket_fdinfo()
                let sfdSize = Int32(MemoryLayout<socket_fdinfo>.stride)
                let res = proc_pidfdinfo(pid, fdInfo.proc_fd, PROC_PIDFDSOCKETINFO, &sfd, sfdSize)
                guard res == sfdSize else {
                    if errno == EPERM || errno == EACCES {
                        skippedCount += 1
                    }
                    continue
                }

                guard sfd.psi.soi_kind == SOCKINFO_TCP else { continue }
                let tcp = sfd.psi.soi_proto.pri_tcp
                guard tcp.tcpsi_state == TSI_S_LISTEN else { continue }

                let port = UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.tcpsi_ini.insi_lport))
                guard port >= 1024, !PortPolicy.blockedSystemPorts.contains(port) else { continue }
                guard isLoopbackOrWildcard(tcp.tcpsi_ini) else { continue }

                if discoveredByPort[port] == nil {
                    let procName = cachedProcName ?? resolveProcessName(pid: pid)
                    cachedProcName = procName
                    discoveredByPort[port] = DiscoveredPort(
                        port: port,
                        processName: procName,
                        kind: classifyProcessKind(name: procName, port: port)
                    )
                }
            }
        }

        let sorted = discoveredByPort.values.sorted { $0.port < $1.port }
        return PortScanResult(ports: sorted, observationScope: .currentUserPartial, skippedCount: skippedCount)
    }

    private static func isLoopbackOrWildcard(_ ini: in_sockinfo) -> Bool {
        if (ini.insi_vflag & UInt8(INI_IPV4)) != 0 {
            let addr4 = ini.insi_laddr.ina_46.i46a_addr4.s_addr
            let loopback4 = UInt32(INADDR_LOOPBACK).bigEndian
            return addr4 == 0 || addr4 == loopback4
        }
        if (ini.insi_vflag & UInt8(INI_IPV6)) != 0 {
            var addr6 = ini.insi_laddr.ina_6
            var any6 = in6addr_any
            var loop6 = in6addr_loopback
            let size = MemoryLayout<in6_addr>.size
            return memcmp(&addr6, &any6, size) == 0 || memcmp(&addr6, &loop6, size) == 0
        }
        return false
    }

    private static func resolveProcessName(pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 256)
        let len = proc_name(pid, &buf, UInt32(buf.count))
        if len > 0 {
            let bytes = buf.prefix(Int(len)).map { UInt8(bitPattern: $0) }
            if let s = String(bytes: bytes, encoding: .utf8), !s.isEmpty {
                return s
            }
        }
        return "pid-\(pid)"
    }

    private static func classifyProcessKind(name: String, port: UInt16) -> String {
        let lower = name.lowercased()
        if lower.contains("node") || lower.contains("next") || port == 3000 {
            return "node"
        }
        if lower.contains("vite") || port == 5173 {
            return "vite"
        }
        if lower.contains("python") || lower.contains("uvicorn") {
            return "python"
        }
        if lower.contains("go") || port == 8080 {
            return "go"
        }
        return "server"
    }
}
