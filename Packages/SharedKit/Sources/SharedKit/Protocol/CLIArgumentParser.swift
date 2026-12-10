import Foundation

public enum CLIParseError: Error, Equatable, Sendable {
    case unknownCommand(String)
    case unknownOption(String)
    case missingValue(option: String)
    case unexpectedValue(option: String)
    case missingPositional(String)
    case unexpectedPositional(String)
    case conflictingOptions(String, String)
    case rejectedURL(String)
    case invalidCompanionPort(String)
    case invalidTimeout(String)

    public var statusCode: String {
        switch self {
        case .unknownCommand:
            return "unknownCommand"
        case .rejectedURL:
            return "rejectedURL"
        default:
            return "badArguments"
        }
    }

    public var message: String {
        switch self {
        case let .unknownCommand(cmd):
            return "Unknown subcommand: \(cmd)"
        case let .unknownOption(opt):
            return "Unknown option: --\(opt)"
        case let .missingValue(opt):
            return "Missing value for --\(opt)"
        case let .unexpectedValue(opt):
            return "Option --\(opt) does not accept a value"
        case let .missingPositional(name):
            return "Missing <\(name)> argument"
        case let .unexpectedPositional(arg):
            return "Unexpected argument: \(arg)"
        case let .conflictingOptions(lhs, rhs):
            return "Options --\(lhs) and --\(rhs) cannot be used together"
        case let .rejectedURL(detail):
            return "URL rejected: \(detail)"
        case let .invalidCompanionPort(detail):
            return detail
        case let .invalidTimeout(raw):
            return "Invalid --timeout '\(raw)' (must be \(IPCBounds.minTimeoutSeconds)...\(IPCBounds.maxTimeoutSeconds) seconds)"
        }
    }
}

/// Command-specific strict CLI option parser preventing missing option values from consuming adjacent flags.
public enum CLIArgumentParser {
    private enum OptionSpec {
        case flag
        case singleValue
        case multiValue
    }

    private static let commandSchemas: [String: [String: OptionSpec]] = [
        "status": [:],
        "ports": [:],
        "pair": [
            "relay": .singleValue,
            "name": .singleValue,
        ],
        "link": [
            "title": .singleValue,
            "note": .singleValue,
            "code": .singleValue,
            "companion-port": .multiValue,
            "push": .flag,
        ],
        "open": [
            "title": .singleValue,
            "note": .singleValue,
            "code": .singleValue,
            "timeout": .singleValue,
            "companion-port": .multiValue,
            "wait": .flag,
            "async": .flag,
        ],
        "wait": [
            "timeout": .singleValue,
        ],
    ]

    public static func parse(command: String, args: [String], isSSH: Bool) throws -> IPCRequest {
        guard let schema = commandSchemas[command] else {
            throw CLIParseError.unknownCommand(command)
        }

        var positionals: [String] = []
        var values: [String: String] = [:]
        var multiValues: [String: [String]] = [:]
        var flags: Set<String> = []

        var i = 0
        while i < args.count {
            let token = args[i]
            if token == "--" {
                positionals.append(contentsOf: args[(i + 1)...])
                break
            }
            if token.hasPrefix("--") {
                let rawBody = String(token.dropFirst(2))
                let parts = rawBody.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let key = String(parts[0])
                let inlineValue = parts.count == 2 ? String(parts[1]) : nil

                guard let spec = schema[key] else {
                    throw CLIParseError.unknownOption(key)
                }

                switch spec {
                case .flag:
                    if inlineValue != nil {
                        throw CLIParseError.unexpectedValue(option: key)
                    }
                    flags.insert(key)
                    i += 1
                case .singleValue:
                    let resolved: String
                    if let inlineValue {
                        guard !inlineValue.isEmpty else {
                            throw CLIParseError.missingValue(option: key)
                        }
                        resolved = inlineValue
                        i += 1
                    } else {
                        guard i + 1 < args.count else {
                            throw CLIParseError.missingValue(option: key)
                        }
                        let next = args[i + 1]
                        guard !next.hasPrefix("--") else {
                            throw CLIParseError.missingValue(option: key)
                        }
                        resolved = next
                        i += 2
                    }
                    values[key] = resolved
                case .multiValue:
                    let resolved: String
                    if let inlineValue {
                        guard !inlineValue.isEmpty else {
                            throw CLIParseError.missingValue(option: key)
                        }
                        resolved = inlineValue
                        i += 1
                    } else {
                        guard i + 1 < args.count else {
                            throw CLIParseError.missingValue(option: key)
                        }
                        let next = args[i + 1]
                        guard !next.hasPrefix("--") else {
                            throw CLIParseError.missingValue(option: key)
                        }
                        resolved = next
                        i += 2
                    }
                    multiValues[key, default: []].append(resolved)
                }
            } else {
                positionals.append(token)
                i += 1
            }
        }

        switch command {
        case "status":
            if let extra = positionals.first {
                throw CLIParseError.unexpectedPositional(extra)
            }
            return IPCRequest(action: .status, isSSHInvocation: isSSH)
        case "ports":
            if let extra = positionals.first {
                throw CLIParseError.unexpectedPositional(extra)
            }
            return IPCRequest(action: .ports, isSSHInvocation: isSSH)
        case "pair":
            if let extra = positionals.first {
                throw CLIParseError.unexpectedPositional(extra)
            }
            return IPCRequest(
                action: .pair,
                relayHost: values["relay"],
                macName: values["name"],
                isSSHInvocation: isSSH
            )
        case "link", "open":
            guard let rawURL = positionals.first else {
                throw CLIParseError.missingPositional("url")
            }
            if positionals.count > 1 {
                throw CLIParseError.unexpectedPositional(positionals[1])
            }
            do {
                _ = try ValidatedHandoffURL(rawURL)
            } catch {
                throw CLIParseError.rejectedURL("\(error)")
            }
            let companions = try parseValidatedCompanionPorts(multiValues["companion-port"] ?? [])
            let timeout = try parseValidatedTimeout(values["timeout"])
            if command == "open", flags.contains("wait"), flags.contains("async") {
                throw CLIParseError.conflictingOptions("wait", "async")
            }
            let shouldWait = (command == "open") && flags.contains("wait")
            return IPCRequest(
                action: command == "link" ? .link : .open,
                url: rawURL,
                title: values["title"],
                note: values["note"],
                copyCode: values["code"],
                companionPorts: companions.isEmpty ? nil : companions,
                push: flags.contains("push") ? true : nil,
                wait: shouldWait ? true : nil,
                timeoutSeconds: timeout,
                isSSHInvocation: isSSH
            )
        case "wait":
            guard let reqId = positionals.first else {
                throw CLIParseError.missingPositional("requestId")
            }
            if positionals.count > 1 {
                throw CLIParseError.unexpectedPositional(positionals[1])
            }
            let timeout = try parseValidatedTimeout(values["timeout"])
            return IPCRequest(
                action: .wait,
                timeoutSeconds: timeout,
                requestId: reqId,
                isSSHInvocation: isSSH
            )
        default:
            throw CLIParseError.unknownCommand(command)
        }
    }

    private static func parseValidatedCompanionPorts(_ rawPorts: [String]) throws -> [UInt16] {
        var out: [UInt16] = []
        for raw in rawPorts {
            guard let parsed = UInt16(raw) else {
                throw CLIParseError.invalidCompanionPort("Invalid --companion-port '\(raw)'")
            }
            do {
                let verified = try PortPolicy.validateLoopbackPort(parsed, isCompanion: true)
                out.append(verified.rawValue)
            } catch {
                throw CLIParseError.invalidCompanionPort("Rejected --companion-port \(parsed): \(error)")
            }
        }
        return out
    }

    private static func parseValidatedTimeout(_ rawValue: String?) throws -> Int? {
        guard let rawValue else { return nil }
        guard let parsed = Int(rawValue), let valid = IPCBounds.validatedTimeoutSeconds(parsed) else {
            throw CLIParseError.invalidTimeout(rawValue)
        }
        return valid
    }
}
